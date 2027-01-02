use super::*;
use getter_operations::local_settings::{
    addresses::now_unix,
    grants::{
        delivery::{
            self,
            apk::{review, ApkFacts},
            intent::{self, TaskStatus},
        },
        PeerSession,
    },
    local_node_id, local_node_key,
    pairing::Target,
};
use serde_json::{json, Value};

const ID: &str = "android/com.example";

fn session(local: &Path, peer: &Path) -> PeerSession {
    let key = |p: &Path| -> [u8; 32] {
        Sha256::digest(
            local_node_key(p)
                .unwrap()
                .key
                .public_key()
                .unwrap()
                .as_ref(),
        )
        .into()
    };
    PeerSession::from_transport(
        local,
        &local_node_id(local).unwrap().to_string(),
        key(local),
        &local_node_id(peer).unwrap().to_string(),
        key(peer),
    )
    .unwrap()
}

fn target(name: &str) -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    getter_operations::startup::bootstrap_data_dir(root).unwrap();
    let repo = root.join("repo/local");
    let pkg = repo.join(ID);
    fs::create_dir_all(&pkg).unwrap();
    // No download candidate, URL, version script or upstream Manifest exists at the destination.
    fs::write(
        pkg.join("metadata.jsonc"),
        json!({"type":"android:app","android":{"package_name":name}}).to_string(),
    )
    .unwrap();
    getter_operations::text_state_store::upsert_repository(
        root,
        &RepositoryId::new("local").unwrap(),
        Some(&repo),
        Some(RepositoryPriority::DEFAULT),
        None,
        false,
    )
    .unwrap();
    getter_operations::text_state_store::upsert_tracked_package(
        root,
        &TrackedPackageUpsert {
            package_id: ID.parse().unwrap(),
            enabled: true,
            favorite: false,
            pin_version: None,
            invalid_version_regex: None,
            include_version_regex: None,
            repository_id: None,
            package_resolution: StoredPackageResolution::OfficialRepositoryPackage,
        },
    )
    .unwrap();
    getter_operations::permissions::grant(root, "install:android/com.example").unwrap();
    temp
}

fn admit(target: &Path, env: &delivery::DeliveryEnvelope) {
    let key = local_node_key(target).unwrap();
    let now = env.sent_at_ms / 1000;
    let policy = intent::DeliveryPolicy {
        receiver_max_age_secs: 300,
        ..Default::default()
    };
    intent::admit_intent_at_target(target, &key, env, policy, now).unwrap();
    intent::advance_target_task_status(
        target,
        &key,
        &env.request_id,
        TaskStatus::NeedsConfirmation,
        None,
        now,
    )
    .unwrap();
}

fn request(origin: &Path, target: &Path, payload: Value) -> delivery::DeliveryEnvelope {
    request_at(origin, target, payload, now_unix())
}

fn request_at(
    origin: &Path,
    target: &Path,
    payload: Value,
    now: i64,
) -> delivery::DeliveryEnvelope {
    getter_operations::startup::bootstrap_data_dir(origin).unwrap();
    for peer in [session(origin, target), session(target, origin)] {
        peer.commit_confirmed(vec!["control".into()]).unwrap();
    }
    let target_id = local_node_id(target).unwrap().to_string();
    let key = local_node_key(target).unwrap();
    let ann = intent::sign_local_enc_key(target, &key).unwrap();
    intent::verify_and_register_peer_enc_key(origin, &target_id, &ann).unwrap();
    let env = delivery::enqueue_delivery(
        origin,
        &local_node_key(origin).unwrap(),
        &target_id,
        &intent::intent_scope_key("install", ID),
        &payload.to_string(),
        None,
        now,
        now * 1000,
    )
    .unwrap();
    admit(target, &env);
    env
}

fn payload(bytes: &[u8]) -> Value {
    json!({"op":"install","object":ID,"target_version":"2","artifact_sha256":digest(bytes)})
}

fn facts(path: &Path) -> Option<ApkFacts> {
    Some(ApkFacts {
        package_name: "com.example".into(),
        version: "2".into(),
        sha256: digest(&fs::read(path).ok()?),
        signer_accepted: true,
    })
}

fn export_apk(root: &Path, bytes: &[u8]) -> PathBuf {
    let pkg = root.join("repo/local").join(ID);
    fs::create_dir_all(pkg.join("files/src")).unwrap();
    fs::write(pkg.join("files/src/output.apk"), bytes).unwrap();
    fs::write(pkg.join("2.lua"),"#!/bin/upa-lua v1\nreturn package_version{build={source={directory='src'},script='build.lua'}}").unwrap();
    fs::write(
        pkg.join("files/build.lua"),
        "return {src_install=function(ctx) ctx.artifact{id='app.apk',path='output.apk'} end}",
    )
    .unwrap();
    let preview = getter_operations::build::preview(root, ID, Some("android-arm64")).unwrap();
    let built = getter_operations::build::execute(
        root,
        ID,
        Some("android-arm64"),
        preview["fingerprint"].as_str().unwrap(),
        false,
    )
    .unwrap();
    assert_eq!(built["artifacts"][0]["sha256"], digest(bytes));
    PathBuf::from(built["artifacts"][0]["path"].as_str().unwrap())
}

#[test]
fn target_receives_builder_output_without_an_upstream_download_and_releases_it_once() {
    let bytes = valid_apk_bytes(b"patched build");
    let builder = target("com.example");
    let output = export_apk(builder.path(), &bytes);
    let dest = target("com.example");
    let root = dest.path();
    let env = request(builder.path(), root, payload(&bytes));
    let preview = || review(root, &env, fs::File::open(&output).unwrap(), facts).unwrap();
    let duplicate = preview();
    let first = preview();
    assert_eq!(first.origin(), env.origin);
    assert_eq!(first.request_id(), env.request_id);
    assert_eq!(first.sha256(), digest(&bytes));
    assert_eq!(first.package_name(), "com.example");
    assert_eq!(first.version(), "2");
    assert_eq!(
        intent::list_target_tasks(root).unwrap()[0].status,
        TaskStatus::NeedsConfirmation
    );
    fs::remove_file(&output).unwrap();
    let approved = first.confirm(facts).unwrap();
    let PlatformInstallRequest::AndroidApk { artifact, .. } = &approved.handoff().request else {
        panic!("not an APK")
    };
    let path = artifact.path.clone();
    assert!(path.starts_with(root));
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert!(duplicate.confirm(facts).is_err());
    for late in [
        TaskStatus::Admitted,
        TaskStatus::NeedsConfirmation,
        TaskStatus::AlreadySatisfied,
    ] {
        assert!(intent::advance_target_task_status(
            root,
            &local_node_key(root).unwrap(),
            &env.request_id,
            late,
            None,
            now_unix()
        )
        .is_err());
    }
    assert!(review(root, &env, bytes.as_slice(), facts).is_err());
    assert_eq!(
        intent::list_target_tasks(root).unwrap()[0].status,
        TaskStatus::Running
    );
    drop(approved);
    assert!(!path.exists());
}

#[test]
fn old_decisions_cannot_claim_a_readmission_after_dedup_recovery() {
    let bytes = valid_apk_bytes(b"recovery");
    let dest = target("com.example");
    let root = dest.path();
    let origin = tempfile::tempdir().unwrap();
    let env = request(origin.path(), root, payload(&bytes));
    let preview = || review(root, &env, bytes.as_slice(), facts).unwrap();
    let old_confirm = preview();
    let old_reject = preview();
    preview().confirm(facts).unwrap();
    fs::remove_file(root.join("var/lib/getter/peer/delivery.db")).unwrap();
    delivery::recover_target_dedup_loss(root).unwrap();
    let peer = session(root, origin.path());
    let rev = peer.revision().unwrap();
    let (reviewed, _) = peer
        .with_target(Target::incoming("127.0.0.1:49152".parse().unwrap()))
        .review_connection([0x5a; 32], rev, true)
        .unwrap();
    reviewed.commit_confirmed(vec!["control".into()]).unwrap();
    admit(root, &env);
    assert!(old_confirm.confirm(facts).is_err());
    assert!(old_reject.reject().is_err());
    preview().confirm(facts).unwrap();
}

#[test]
fn expired_target_window_rejects_before_reading_an_unexpired_sender_stream() {
    let bytes = valid_apk_bytes(b"old");
    let dest = target("com.example");
    let env = request_at(
        tempfile::tempdir().unwrap().path(),
        dest.path(),
        payload(&bytes),
        now_unix() - 600,
    );
    assert!(env.expires_at_unix > now_unix());
    assert!(review(dest.path(), &env, bytes.as_slice(), |_| panic!(
        "must not inspect expired request"
    ))
    .is_err());
}

#[test]
fn missing_or_conflicting_request_fields_never_offer_an_install() {
    let bytes = valid_apk_bytes(b"local");
    let dest = target("com.example");
    for (key, value) in [
        ("target_version", Value::Null),
        ("artifact_sha256", Value::Null),
        ("target_version", json!("3")),
        ("artifact_sha256", json!(digest(b"other"))),
        ("object", json!("android/other")),
        ("op", json!("upgrade")),
        ("options", json!({"unreviewed":"yes"})),
    ] {
        let mut body = payload(&bytes);
        body[key] = value;
        let env = request(tempfile::tempdir().unwrap().path(), dest.path(), body);
        assert!(
            review(dest.path(), &env, bytes.as_slice(), facts).is_err(),
            "{key}"
        );
    }
}

#[test]
fn mismatched_bytes_identity_or_grants_cannot_be_confirmed_and_rejection_is_final() {
    let bytes = valid_apk_bytes(b"local");
    let dest = target("com.example");
    let root = dest.path();
    let env = request(tempfile::tempdir().unwrap().path(), root, payload(&bytes));
    let preview = || review(root, &env, bytes.as_slice(), facts).unwrap();
    assert!(review(root, &env, valid_apk_bytes(b"changed").as_slice(), facts).is_err());
    assert!(review(root, &env, bytes.as_slice(), |_| None).is_err());
    let mut path = PathBuf::new();
    let pending = review(root, &env, bytes.as_slice(), |p| {
        path = p.to_owned();
        facts(p)
    })
    .unwrap();
    fs::write(&path, valid_apk_bytes(b"tampered")).unwrap();
    assert!(pending.confirm(facts).is_err());
    assert!(!path.exists());
    assert!(preview()
        .confirm(|path| {
            fs::write(path, valid_apk_bytes(b"different snapshot")).unwrap();
            let other = facts(path);
            fs::write(path, &bytes).unwrap();
            other
        })
        .is_err());
    for (name, version, signer) in [
        ("other", "2", true),
        ("com.example", "3", true),
        ("com.example", "2", false),
    ] {
        assert!(preview()
            .confirm(|_| Some(ApkFacts {
                package_name: name.into(),
                version: version.into(),
                sha256: digest(&bytes),
                signer_accepted: signer
            }))
            .is_err());
    }
    assert!(preview()
        .confirm(|p| {
            getter_operations::permissions::revoke(root, "install:android/com.example").unwrap();
            facts(p)
        })
        .is_err());
    getter_operations::permissions::grant(root, "install:android/com.example").unwrap();
    let other = preview();
    preview().reject().unwrap();
    assert!(other.confirm(facts).is_err());
    assert_eq!(
        intent::list_target_tasks(root).unwrap()[0].status,
        TaskStatus::Failed
    );
}
