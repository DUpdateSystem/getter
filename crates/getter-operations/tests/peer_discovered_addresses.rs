//! Item 2 (REQUIREMENTS.md): per-device versioned, TTL-bounded, scope-propagated
//! discovered addresses verified against original peer ML-DSA-65 keys, with manual
//! addresses preserved as editable fallback, plus offline subscription invariants.

#![cfg(target_os = "linux")]

use getter_operations::local_settings::{
    addresses::{
        self, AddressAnnouncement, AddressScope, SignedAddressAnnouncement,
        DEFAULT_DISCOVERED_TTL_SECS, MAX_DISCOVERED_TTL_SECS,
    },
    execute,
    grants::PeerSession,
    local_node_id, local_node_key,
    pairing::{self, Failure, Target},
    Error, Request,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::Path;

fn node_fingerprint(dir: &Path) -> ([u8; 32], String) {
    let key = local_node_key(dir).unwrap();
    let spki = key.key.public_key().unwrap();
    let digest: [u8; 32] = Sha256::digest(spki.as_ref()).into();
    let fp = pairing::fingerprint(&digest);
    (digest, fp)
}

fn pair_a_with_b(dir_a: &Path, dir_b: &Path, manual_addr: &str) -> (String, String, PeerSession) {
    let id_a = local_node_id(dir_a).unwrap().to_string();
    let id_b = local_node_id(dir_b).unwrap().to_string();
    let (key_a, _) = node_fingerprint(dir_a);
    let (key_b, _) = node_fingerprint(dir_b);

    let session = PeerSession::from_transport(dir_a, &id_a, key_a, &id_b, key_b)
        .unwrap()
        .with_target(Target::new(Some("PeerB".into()), manual_addr, None).unwrap());
    session.commit_confirmed(vec!["inventory".into()]).unwrap();
    (id_a, id_b, session)
}

fn sign_for(
    dir: &Path,
    revision: u64,
    scope: AddressScope,
    addrs: Vec<String>,
    expires_at_unix: i64,
    now: i64,
) -> SignedAddressAnnouncement {
    let id = local_node_id(dir).unwrap().to_string();
    let (_, fp) = node_fingerprint(dir);
    let key = local_node_key(dir).unwrap();
    let ann = AddressAnnouncement {
        peer_id: id,
        peer_fingerprint: fp,
        revision,
        expires_at_unix,
        scope,
        addresses: addrs,
    };
    SignedAddressAnnouncement::sign(ann, &key, now).unwrap()
}

#[test]
fn discovered_addresses_verify_original_key_enforce_revisions_ttl_and_preserve_manual_fallback() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    let manual_b = "10.0.0.10:7420";
    let (_, id_b, _) = pair_a_with_b(dir_a.path(), dir_b.path(), manual_b);

    let now = addresses::now_unix();

    // 1. Unpaired peer C is rejected.
    let ann_c = sign_for(
        dir_c.path(),
        1,
        AddressScope::Private,
        vec!["10.0.0.30:7420".into()],
        now + 600,
        now,
    );
    assert!(matches!(
        addresses::record_announcement(dir_a.path(), &ann_c, now),
        Err(Error::Pairing(Failure::BindingMismatch))
    ));

    // 2. Forged signature (C signing with B's peer_id) is rejected.
    let (_, fp_b) = node_fingerprint(dir_b.path());
    let key_c = local_node_key(dir_c.path()).unwrap();
    let forged = SignedAddressAnnouncement {
        announcement: AddressAnnouncement {
            peer_id: id_b.clone(),
            peer_fingerprint: fp_b.clone(),
            revision: 1,
            expires_at_unix: now + 600,
            scope: AddressScope::Private,
            addresses: vec!["10.0.0.99:7420".into()],
        },
        spki: ann_c.spki.clone(),
        signature: ann_c.signature.clone(),
    };
    assert!(matches!(
        addresses::record_announcement(dir_a.path(), &forged, now),
        Err(Error::Pairing(Failure::IdentityMismatch))
    ));
    drop(key_c);

    // 3. Scope mismatch (loopback IP claiming Global, or private IP claiming Global) rejected.
    let key_b = local_node_key(dir_b.path()).unwrap();
    let bad_scope = AddressAnnouncement {
        peer_id: id_b.clone(),
        peer_fingerprint: fp_b.clone(),
        revision: 1,
        expires_at_unix: now + 600,
        scope: AddressScope::Global,
        addresses: vec!["10.0.0.20:7420".into()],
    };
    assert!(SignedAddressAnnouncement::sign(bad_scope, &key_b, now).is_err());

    // 4. Over-long TTL rejected.
    let bad_ttl = AddressAnnouncement {
        peer_id: id_b.clone(),
        peer_fingerprint: fp_b.clone(),
        revision: 1,
        expires_at_unix: now + MAX_DISCOVERED_TTL_SECS + 10,
        scope: AddressScope::Private,
        addresses: vec!["10.0.0.20:7420".into()],
    };
    assert!(SignedAddressAnnouncement::sign(bad_ttl, &key_b, now).is_err());

    // 5. Valid rev 2 accepted; rev 1 (stale) ignored; rev 2 identical is idempotent; rev 2 conflicting rejected.
    let rev2 = sign_for(
        dir_b.path(),
        2,
        AddressScope::Private,
        vec!["10.0.0.20:7420".into()],
        now + DEFAULT_DISCOVERED_TTL_SECS,
        now,
    );
    assert!(addresses::record_announcement(dir_a.path(), &rev2, now).unwrap());

    let rev1 = sign_for(
        dir_b.path(),
        1,
        AddressScope::Private,
        vec!["10.0.0.19:7420".into()],
        now + DEFAULT_DISCOVERED_TTL_SECS,
        now,
    );
    assert!(!addresses::record_announcement(dir_a.path(), &rev1, now).unwrap());
    assert!(!addresses::record_announcement(dir_a.path(), &rev2, now).unwrap());

    let rev2_conflict = sign_for(
        dir_b.path(),
        2,
        AddressScope::Private,
        vec!["10.0.0.21:7420".into()],
        now + DEFAULT_DISCOVERED_TTL_SECS,
        now,
    );
    assert!(addresses::record_announcement(dir_a.path(), &rev2_conflict, now).is_err());

    // 6. Manual address in peer_list is NEVER overwritten and remains editable.
    let list = execute(dir_a.path(), Request::PeerList { legacy: None }).unwrap();
    let b_row = list["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id_b)
        .unwrap();
    assert_eq!(b_row["seeds"], json!([manual_b]));
    let manual_key = b_row["manual"][0]["key"].as_str().unwrap().to_owned();

    // 7. SavedBinding::select_target starts at manual (preferred), rotates to discovered,
    // and wraps back to manual as final fallback.
    let rows = Target::saved_rows(dir_a.path()).unwrap();
    let binding = rows
        .into_iter()
        .find_map(|r| r.binding)
        .expect("bound peer B");
    let (k1, t1, _) = binding
        .select_target(dir_a.path(), &manual_key, None)
        .unwrap();
    assert_eq!(k1, manual_key);
    assert_eq!(t1.address, manual_b);

    let (k2, t2, _) = binding
        .select_target(dir_a.path(), &manual_key, Some(&k1))
        .unwrap();
    assert_eq!(t2.address, "10.0.0.20:7420");
    assert!(k2.starts_with("discovered:"));

    let (k3, t3, _) = binding
        .select_target(dir_a.path(), &manual_key, Some(&k2))
        .unwrap();
    assert_eq!(k3, manual_key);
    assert_eq!(t3.address, manual_b);

    // 8. Expired announcement is not returned when now advances past TTL.
    assert!(
        addresses::active_for_peer(dir_a.path(), &id_b, now + DEFAULT_DISCOVERED_TTL_SECS + 1)
            .unwrap()
            .is_none()
    );

    // 9. Unpair prunes discovered addresses.
    let preview = execute(
        dir_a.path(),
        Request::PeerUnpair {
            peer_id: id_b.clone(),
            base_hash: None,
            confirm: false,
            keep_addresses: false,
        },
    )
    .unwrap();
    execute(
        dir_a.path(),
        Request::PeerUnpair {
            peer_id: id_b.clone(),
            base_hash: Some(preview["base_hash"].as_str().unwrap().into()),
            confirm: true,
            keep_addresses: false,
        },
    )
    .unwrap();
    assert!(addresses::active_for_peer(dir_a.path(), &id_b, now)
        .unwrap()
        .is_none());
}

#[test]
fn scope_filtered_propagation_respects_boundaries_and_never_echoes_back() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let dir_c = tempfile::tempdir().unwrap();
    let dir_d = tempfile::tempdir().unwrap();

    let (_, id_b, _) = pair_a_with_b(dir_a.path(), dir_b.path(), "127.0.0.1:7421");
    let (_, id_c, _) = pair_a_with_b(dir_a.path(), dir_c.path(), "10.0.0.30:7420");
    let (_, id_d, _) = pair_a_with_b(dir_a.path(), dir_d.path(), "93.184.216.34:7420");

    let now = addresses::now_unix();
    let ann_b = sign_for(
        dir_b.path(),
        1,
        AddressScope::Loopback,
        vec!["127.0.0.1:7421".into()],
        now + 600,
        now,
    );
    let ann_c = sign_for(
        dir_c.path(),
        1,
        AddressScope::Private,
        vec!["10.0.0.31:7420".into()],
        now + 600,
        now,
    );
    let ann_d = sign_for(
        dir_d.path(),
        1,
        AddressScope::Global,
        vec!["93.184.216.35:7420".into()],
        now + 600,
        now,
    );
    assert_eq!(
        addresses::record_announcements(dir_a.path(), &[ann_b, ann_c, ann_d], now).unwrap(),
        3
    );

    // To a Global-scope recipient (D): only Global announcements (none since D is excluded!).
    let to_d =
        addresses::propagatable_announcements(dir_a.path(), &id_d, AddressScope::Global, now)
            .unwrap();
    assert!(
        to_d.is_empty(),
        "Loopback and Private must not leak to Global, and D must not echo"
    );

    // To a Private-scope recipient (C): Global (D) propagates; Loopback (B) does not; C does not echo.
    let to_c =
        addresses::propagatable_announcements(dir_a.path(), &id_c, AddressScope::Private, now)
            .unwrap();
    assert_eq!(to_c.len(), 1);
    assert_eq!(to_c[0].announcement.peer_id, id_d);

    // To a Loopback-scope recipient (B): Private (C) and Global (D) propagate; B does not echo.
    let to_b =
        addresses::propagatable_announcements(dir_a.path(), &id_b, AddressScope::Loopback, now)
            .unwrap();
    assert_eq!(to_b.len(), 2);
    assert!(to_b.iter().all(|e| e.announcement.peer_id != id_b));
}

#[test]
fn offline_subscription_changes_do_not_mutate_grants_or_addresses_and_rotate_subscription_id() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();
    let manual_b = "10.0.0.44:7420";
    let (_, id_b, _) = pair_a_with_b(dir_a.path(), dir_b.path(), manual_b);

    let now = addresses::now_unix();
    let ann_b = sign_for(
        dir_b.path(),
        1,
        AddressScope::Private,
        vec!["10.0.0.45:7420".into()],
        now + 600,
        now,
    );
    addresses::record_announcement(dir_a.path(), &ann_b, now).unwrap();

    // Subscribe offline -> gets subscription ID.
    let sub0 = execute(
        dir_a.path(),
        Request::PeerSubscription {
            peer_id: id_b.clone(),
        },
    )
    .unwrap();
    assert_eq!(sub0["inventory"], false);
    let sub1 = execute(
        dir_a.path(),
        Request::SetPeerSubscription {
            peer_id: id_b.clone(),
            base_hash: sub0["base_hash"].as_str().unwrap().into(),
            inventory: true,
        },
    )
    .unwrap();
    assert_eq!(sub1["inventory"], true);
    let first_hash = sub1["base_hash"].as_str().unwrap().to_owned();

    // Unsubscribe offline -> does not drop permissions, manual addresses, or discovered addresses.
    let sub2 = execute(
        dir_a.path(),
        Request::SetPeerSubscription {
            peer_id: id_b.clone(),
            base_hash: first_hash.clone(),
            inventory: false,
        },
    )
    .unwrap();
    assert_eq!(sub2["inventory"], false);

    // Re-subscribe -> allocates a brand new subscription ID (reflected in a new base_hash).
    let sub3 = execute(
        dir_a.path(),
        Request::SetPeerSubscription {
            peer_id: id_b.clone(),
            base_hash: sub2["base_hash"].as_str().unwrap().into(),
            inventory: true,
        },
    )
    .unwrap();
    assert_eq!(sub3["inventory"], true);
    assert_ne!(first_hash, sub3["base_hash"].as_str().unwrap());

    // Grants, manual addresses, and discovered addresses remain completely untouched.
    let perms = execute(
        dir_a.path(),
        Request::PeerPermissions {
            peer_id: id_b.clone(),
        },
    )
    .unwrap();
    assert_eq!(perms["permissions"], json!(["inventory"]));
    let list = execute(dir_a.path(), Request::PeerList { legacy: None }).unwrap();
    let b_row = list["peers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["id"] == id_b)
        .unwrap();
    assert_eq!(b_row["seeds"], json!([manual_b]));
    assert_eq!(
        addresses::active_for_peer(dir_a.path(), &id_b, now)
            .unwrap()
            .unwrap()
            .addresses,
        vec!["10.0.0.45".to_string() + ":7420"]
    );
}

#[test]
fn address_scope_classification_covers_embedded_ipv4_and_rejects_non_routable() {
    // IPv4-mapped IPv6 (::ffff:0:0/96)
    assert_eq!(
        AddressScope::classify_address("[::ffff:127.0.0.1]:7420"),
        Some(AddressScope::Loopback)
    );
    assert_eq!(
        AddressScope::classify_address("[::ffff:10.0.0.1]:7420"),
        Some(AddressScope::Private)
    );
    assert_eq!(
        AddressScope::classify_address("[::ffff:100.64.0.1]:7420"),
        Some(AddressScope::Private)
    );
    assert_eq!(
        AddressScope::classify_address("[::ffff:169.254.169.254]:80"),
        None
    );
    assert_eq!(
        AddressScope::classify_address("[::ffff:0.0.0.0]:7420"),
        None
    );
    assert_eq!(
        AddressScope::classify_address("[::ffff:203.0.113.1]:7420"),
        None
    );
    assert_eq!(
        AddressScope::classify_address("[::ffff:93.184.216.34]:7420"),
        Some(AddressScope::Global)
    );

    // Deprecated IPv4-compatible IPv6 (::/96) rejected
    assert_eq!(AddressScope::classify_address("[::127.0.0.1]:7420"), None);
    assert_eq!(AddressScope::classify_address("[::10.0.0.1]:7420"), None);
    assert_eq!(
        AddressScope::classify_address("[::93.184.216.34]:7420"),
        None
    );

    // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
    assert_eq!(
        AddressScope::classify_address("[64:ff9b::127.0.0.1]:7420"),
        Some(AddressScope::Loopback)
    );
    assert_eq!(
        AddressScope::classify_address("[64:ff9b::10.0.0.1]:7420"),
        Some(AddressScope::Private)
    );
    assert_eq!(
        AddressScope::classify_address("[64:ff9b::169.254.169.254]:80"),
        None
    );
    assert_eq!(
        AddressScope::classify_address("[64:ff9b::93.184.216.34]:7420"),
        Some(AddressScope::Global)
    );
    // Local-use NAT64 (64:ff9b:1::/48) rejected as prefix-length-ambiguous (RFC 6052)
    assert_eq!(
        AddressScope::classify_address("[64:ff9b:1::93.184.216.34]:7420"),
        None
    );
    assert_eq!(
        AddressScope::classify_address("[64:ff9b:1:7f00:0:100:808:808]:80"),
        None
    );
    assert_eq!(
        AddressScope::classify_address("[64:ff9b:1::169.254.169.254]:80"),
        None
    );

    // 6to4 (2002::/16)
    assert_eq!(
        AddressScope::classify_address("[2002:7f00:0001::1]:7420"),
        Some(AddressScope::Loopback)
    );
    assert_eq!(
        AddressScope::classify_address("[2002:0a00:0001::1]:7420"),
        Some(AddressScope::Private)
    );
    assert_eq!(
        AddressScope::classify_address("[2002:a9fe:a9fe::1]:80"),
        None
    );
    assert_eq!(
        AddressScope::classify_address("[2002:5db8:d822::1]:7420"),
        Some(AddressScope::Global)
    );

    // Non-routable IPv4 and IPv6 ranges rejected
    for rejected in [
        "0.0.0.0:7420",
        "0.1.2.3:7420",
        "169.254.169.254:80",
        "192.0.0.1:7420",
        "192.0.2.1:7420",
        "198.18.0.1:7420",
        "198.51.100.1:7420",
        "203.0.113.1:7420",
        "224.0.0.1:7420",
        "240.0.0.1:7420",
        "255.255.255.255:7420",
        "[::]:7420",
        "[100::1]:7420",
        "[2001::1]:7420",
        "[2001:2::1]:7420",
        "[2001:10::1]:7420",
        "[2001:20::1]:7420",
        "[2001:db8::1]:7420",
        "[fe80::1]:7420",
        "[fec0::1]:7420",
        "[ff02::1]:7420",
    ] {
        assert_eq!(
            AddressScope::classify_address(rejected),
            None,
            "{rejected} must be rejected as non-routable"
        );
    }

    // Valid IPv6 ULA & global unicast + single-label hostname -> Private
    assert_eq!(
        AddressScope::classify_address("[fd12:3456:789a::1]:7420"),
        Some(AddressScope::Private)
    );
    assert_eq!(
        AddressScope::classify_address("[2606:2800:220:1:248:1893:25c8:1946]:7420"),
        Some(AddressScope::Global)
    );
    assert_eq!(
        AddressScope::classify_address("my-nas:7420"),
        Some(AddressScope::Private)
    );
    assert_eq!(
        AddressScope::classify_address("peer.example.com:7420"),
        Some(AddressScope::Global)
    );
    assert_eq!(
        AddressScope::classify_address("localhost:7420"),
        Some(AddressScope::Loopback)
    );
    // Trailing-dot FQDNs strip the root dot before scope classification
    assert_eq!(
        AddressScope::classify_address("nas.:7420"),
        Some(AddressScope::Private)
    );
    assert_eq!(
        AddressScope::classify_address("localhost.:7420"),
        Some(AddressScope::Loopback)
    );
    assert_eq!(
        AddressScope::classify_address("mybox.local.:7420"),
        Some(AddressScope::Private)
    );
    assert_eq!(
        AddressScope::classify_address("example.com.:443"),
        Some(AddressScope::Global)
    );
    assert_eq!(AddressScope::classify_address(".:7420"), None);

    // Announcement validation rejects IPv4-mapped loopback/metadata claiming Global
    let dir_b = tempfile::tempdir().unwrap();
    let id_b = local_node_id(dir_b.path()).unwrap().to_string();
    let (_, fp_b) = node_fingerprint(dir_b.path());
    let now = addresses::now_unix();
    for bad in ["[::ffff:127.0.0.1]:7420", "[::ffff:169.254.169.254]:80"] {
        let ann = AddressAnnouncement {
            peer_id: id_b.clone(),
            peer_fingerprint: fp_b.clone(),
            revision: 1,
            expires_at_unix: now + 600,
            scope: AddressScope::Global,
            addresses: vec![bad.into()],
        };
        assert!(
            ann.validate(now).is_err(),
            "{bad} must fail Global validation"
        );
    }
}

#[test]
fn local_revision_is_monotonic_across_restarts_and_binding_scoping_blocks_pre_unpair_entries() {
    let dir_a = tempfile::tempdir().unwrap();
    let dir_b = tempfile::tempdir().unwrap();

    // Persistent monotonic local revision counter across restarts (even before pairing).
    assert_eq!(addresses::allocate_local_revision(dir_b.path()).unwrap(), 1);
    assert_eq!(addresses::allocate_local_revision(dir_b.path()).unwrap(), 2);
    assert_eq!(addresses::allocate_local_revision(dir_b.path()).unwrap(), 3);

    // Pair A with B, record a discovered address, snapshot discovered_addresses.json,
    // unpair B, re-pair same UUID + same key, and restore the pre-unpair discovered cache
    // (simulating a failed best-effort prune). The old binding-scoped entry must be ignored.
    let manual_b = "10.0.0.50:7420";
    let (_, id_b, _) = pair_a_with_b(dir_a.path(), dir_b.path(), manual_b);
    let now = addresses::now_unix();
    let ann_b = sign_for(
        dir_b.path(),
        1,
        AddressScope::Private,
        vec!["10.0.0.51:7420".into()],
        now + 600,
        now,
    );
    assert!(addresses::record_announcement(dir_a.path(), &ann_b, now).unwrap());
    let store_path = dir_a
        .path()
        .join("var/lib/getter/peer/discovered_addresses.json");
    let pre_unpair_cache = std::fs::read(&store_path).unwrap();

    // Unpair B on A.
    let preview = execute(
        dir_a.path(),
        Request::PeerUnpair {
            peer_id: id_b.clone(),
            base_hash: None,
            confirm: false,
            keep_addresses: false,
        },
    )
    .unwrap();
    execute(
        dir_a.path(),
        Request::PeerUnpair {
            peer_id: id_b.clone(),
            base_hash: Some(preview["base_hash"].as_str().unwrap().into()),
            confirm: true,
            keep_addresses: false,
        },
    )
    .unwrap();

    // Re-pair same UUID + same key (rotates local peer.binding lifetime).
    pair_a_with_b(dir_a.path(), dir_b.path(), manual_b);
    // Simulate a missed prune by restoring the pre-unpair discovered_addresses.json.
    std::fs::write(&store_path, pre_unpair_cache).unwrap();

    assert!(
        addresses::active_for_peer(dir_a.path(), &id_b, now)
            .unwrap()
            .is_none(),
        "pre-unpair discovered entry must not resurface after same-key re-pairing"
    );
}
