//! Integration & unit tests for the two-layer Telegram Channel software source.

use getter_core::provider_setup::{InMemorySecretStore, SecretStore};
use getter_operations::download::{RuntimeDownloadResponseInfo, RuntimeDownloadSink};
use getter_operations::provider_secrets::{
    self, TELEGRAM_API_HASH_SECRET_REF, TELEGRAM_API_ID_SECRET_REF, TELEGRAM_SESSION_SECRET_REF,
};
use getter_operations::telegram::{
    build_channel_candidates, build_telegram_file_url, compute_chunk_resume_alignment,
    extract_version, load_channel_sync_state, parse_flood_wait_seconds, parse_human_size_bytes,
    parse_telegram_file_url, parse_tme_web_preview_html, save_channel_sync_state,
    stream_chunk_source_to_sink, validate_api_credentials, ChannelSyncState, SecretBackedSession,
    TelegramChannelMessage, TelegramChannelMode, TelegramChannelTarget, TelegramChunkSource,
    TelegramError, TELEGRAM_DOWNLOAD_CHUNK_SIZE, TELEGRAM_MY_APPS_URL,
};
use grammers_mtsender::{InvocationError, RpcError};
use serde_json::{json, Value};
use std::sync::Arc;
use tempfile::TempDir;

const SAMPLE_TME_HTML: &str = r#"
<div class="tgme_widget_message_wrap">
  <div class="tgme_widget_message" data-post="upallci/1016">
    <div class="tgme_widget_message_document_wrap">
      <div class="tgme_widget_message_document_title">UpgradeAll-v2.12.0-arm64-v8a-release.apk</div>
      <div class="tgme_widget_message_document_extra">28.5 MB</div>
    </div>
    <div class="tgme_widget_message_text">Release v2.12.0 &amp; bugfixes<br>ARM64 Android build</div>
    <div class="tgme_widget_message_footer">
      <time datetime="2026-12-31T05:10:00+00:00">05:10</time>
    </div>
  </div>
</div>
<div class="tgme_widget_message_wrap">
  <div class="tgme_widget_message" data-post="upallci/1017">
    <div class="tgme_widget_message_document_wrap">
      <div class="tgme_widget_message_document_title">UpgradeAll-v2.12.0-x86_64.AppImage</div>
      <div class="tgme_widget_message_document_extra">41.2 MB</div>
    </div>
    <div class="tgme_widget_message_text">Linux x86_64 AppImage build</div>
    <div class="tgme_widget_message_footer">
      <time datetime="2026-12-31T05:12:00+00:00">05:12</time>
    </div>
  </div>
</div>
<div class="tgme_widget_message_wrap">
  <div class="tgme_widget_message" data-post="upallci/1018">
    <div class="tgme_widget_message_text">Mirror release v2.13.0-beta.1 available at <a href="https://github.com/DUpdateSystem/UpgradeAll/releases/download/v2.13.0-beta.1/UpgradeAll-v2.13.0-beta.1-arm64-v8a.apk">GitHub Release</a></div>
    <div class="tgme_widget_message_footer">
      <time datetime="2026-12-31T06:00:00+00:00">06:00</time>
    </div>
  </div>
</div>
"#;

#[test]
fn parses_all_telegram_channel_target_formats() {
    assert_eq!(
        TelegramChannelTarget::parse("@upallci").unwrap(),
        TelegramChannelTarget::Public {
            username: "upallci".to_owned()
        }
    );
    assert_eq!(
        TelegramChannelTarget::parse("https://t.me/s/UpAllCI?before=1020").unwrap(),
        TelegramChannelTarget::Public {
            username: "upallci".to_owned()
        }
    );
    assert_eq!(
        TelegramChannelTarget::parse("https://t.me/upallci/1016").unwrap(),
        TelegramChannelTarget::Public {
            username: "upallci".to_owned()
        }
    );
    assert_eq!(
        TelegramChannelTarget::parse("https://t.me/c/1234567890/42").unwrap(),
        TelegramChannelTarget::PrivateId {
            channel_id: 1234567890
        }
    );
    assert_eq!(
        TelegramChannelTarget::parse("-1001234567890").unwrap(),
        TelegramChannelTarget::PrivateId {
            channel_id: 1234567890
        }
    );
    assert_eq!(
        TelegramChannelTarget::parse("https://t.me/+AbCdEf123").unwrap(),
        TelegramChannelTarget::InviteLink {
            invite_url: "https://t.me/+AbCdEf123".to_owned(),
            hash: "AbCdEf123".to_owned()
        }
    );
    assert!(TelegramChannelTarget::parse("https://github.com/foo/bar").is_err());
}

#[test]
fn parses_tme_web_preview_html_and_filters_with_regex() {
    let msgs = parse_tme_web_preview_html(SAMPLE_TME_HTML, "upallci");
    assert_eq!(msgs.len(), 3);
    // Newest first
    assert_eq!(msgs[0].message_id, 1018);
    assert_eq!(msgs[0].external_urls.len(), 1);
    assert!(msgs[0].external_urls[0].ends_with("UpgradeAll-v2.13.0-beta.1-arm64-v8a.apk"));

    assert_eq!(msgs[1].message_id, 1017);
    assert_eq!(
        msgs[1].document_name.as_deref(),
        Some("UpgradeAll-v2.12.0-x86_64.AppImage")
    );
    assert_eq!(msgs[1].document_size_display.as_deref(), Some("41.2 MB"));

    assert_eq!(msgs[2].message_id, 1016);
    assert_eq!(msgs[2].post_url, "https://t.me/upallci/1016");
    assert!(msgs[2].text.contains("Release v2.12.0 & bugfixes"));
    assert!(msgs[2].document_size_bytes.unwrap() > 29_000_000);

    // Filter only arm64 APKs in anonymous mode
    let target = TelegramChannelTarget::parse("@upallci").unwrap();
    let anon = build_channel_candidates(
        &target,
        &msgs,
        TelegramChannelMode::Anonymous,
        Some(r"arm64-v8a.*\.apk$"),
        None,
    )
    .unwrap();
    assert_eq!(anon.len(), 2);

    // External GitHub direct URL is directly downloadable even in anonymous mode
    assert_eq!(anon[0].version, "2.13.0-beta.1");
    assert!(anon[0].download_available);
    assert!(!anon[0].telegram_track_only);
    assert!(anon[0].url.starts_with("https://github.com/"));

    // Telegram-only attachment in anonymous mode is honest track-only with MTProto remediation
    assert_eq!(anon[1].version, "2.12.0");
    assert!(!anon[1].download_available);
    assert!(anon[1].telegram_track_only);
    assert_eq!(anon[1].url, "https://t.me/upallci/1016");
    let hint = anon[1].remediation_hint.as_deref().unwrap();
    assert!(hint.contains("MTProto mode (Recommended)"));
    assert!(hint.contains(TELEGRAM_MY_APPS_URL));

    // Custom version_regex extracts exact semver
    let with_ver = build_channel_candidates(
        &target,
        &msgs,
        TelegramChannelMode::Mtproto,
        Some(r"arm64-v8a.*\.apk$"),
        Some(r"v(\d+\.\d+\.\d+)"),
    )
    .unwrap();
    assert_eq!(with_ver[1].version, "2.12.0");
    assert!(with_ver[1].download_available);
    assert!(!with_ver[1].telegram_track_only);
    assert!(with_ver[1].url.starts_with("telegram-file://upallci/1016/"));
}

#[test]
fn telegram_file_url_roundtrips_public_and_private_channels() {
    let pub_target = TelegramChannelTarget::parse("@upallci").unwrap();
    let u1 = build_telegram_file_url(&pub_target, 1024, "UpgradeAll v2.12 (arm64).apk");
    let p1 = parse_telegram_file_url(&u1).unwrap();
    assert_eq!(p1.target, pub_target);
    assert_eq!(p1.message_id, 1024);
    assert_eq!(p1.filename, "UpgradeAll v2.12 (arm64).apk");

    let priv_target = TelegramChannelTarget::parse("https://t.me/c/987654321").unwrap();
    let u2 = build_telegram_file_url(&priv_target, 55, "secret.apk");
    let p2 = parse_telegram_file_url(&u2).unwrap();
    assert_eq!(p2.target, priv_target);
    assert_eq!(p2.message_id, 55);
    assert_eq!(p2.filename, "secret.apk");
}

#[test]
fn incremental_min_id_and_flood_wait_state_persistence() {
    let dir = TempDir::new().unwrap();
    let mut state = ChannelSyncState::default();
    state.merge_new_messages(vec![TelegramChannelMessage {
        message_id: 100,
        post_url: "https://t.me/upallci/100".to_owned(),
        text: "first".to_owned(),
        timestamp: None,
        document_name: Some("app-1.0.0.apk".to_owned()),
        document_size_bytes: Some(1024),
        document_size_display: Some("1.0 KB".to_owned()),
        external_urls: vec![],
    }]);
    assert_eq!(state.last_seen_message_id, 100);

    state.merge_new_messages(vec![TelegramChannelMessage {
        message_id: 105,
        post_url: "https://t.me/upallci/105".to_owned(),
        text: "second".to_owned(),
        timestamp: None,
        document_name: Some("app-1.1.0.apk".to_owned()),
        document_size_bytes: Some(2048),
        document_size_display: Some("2.0 KB".to_owned()),
        external_urls: vec![],
    }]);
    assert_eq!(state.last_seen_message_id, 105);
    assert_eq!(state.cached_messages.len(), 2);
    assert_eq!(state.cached_messages[0].message_id, 105);

    state.record_flood_wait(1_700_000_000, 45);
    assert_eq!(state.remaining_flood_wait_secs(1_700_000_010), Some(35));
    assert_eq!(state.remaining_flood_wait_secs(1_700_000_050), None);

    save_channel_sync_state(dir.path(), "upallci", &state).unwrap();
    let reloaded = load_channel_sync_state(dir.path(), "upallci");
    assert_eq!(reloaded, state);

    // FLOOD_WAIT RpcError parser
    let flood_err = InvocationError::Rpc(RpcError {
        code: 420,
        name: "FLOOD_WAIT".to_owned(),
        value: Some(31),
        caused_by: None,
    });
    assert_eq!(parse_flood_wait_seconds(&flood_err), Some(31));
}

struct MockChunkSource {
    chunks: Vec<Vec<u8>>,
    total: u64,
    idx: usize,
}

impl TelegramChunkSource for MockChunkSource {
    fn total_bytes(&self) -> Option<u64> {
        Some(self.total)
    }

    fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, TelegramError> {
        if self.idx >= self.chunks.len() {
            return Ok(None);
        }
        let out = self.chunks[self.idx].clone();
        self.idx += 1;
        Ok(Some(out))
    }
}

struct RecordingSink {
    info: Option<RuntimeDownloadResponseInfo>,
    total: Option<u64>,
    written: Vec<u8>,
    cancel_after_chunks: Option<usize>,
    chunks_seen: usize,
}

impl RuntimeDownloadSink for RecordingSink {
    fn set_total_bytes(&mut self, total_bytes: Option<u64>) -> Result<(), String> {
        self.total = total_bytes;
        Ok(())
    }

    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        self.chunks_seen += 1;
        self.written.extend_from_slice(chunk);
        Ok(())
    }

    fn begin_response(&mut self, info: &RuntimeDownloadResponseInfo) -> Result<(), String> {
        self.info = Some(info.clone());
        Ok(())
    }

    fn is_canceled(&mut self) -> bool {
        self.cancel_after_chunks
            .is_some_and(|limit| self.chunks_seen >= limit)
    }
}

#[test]
fn chunked_part_resume_handles_mid_chunk_offset_and_cancellation() {
    let (skip, discard) = compute_chunk_resume_alignment(
        (TELEGRAM_DOWNLOAD_CHUNK_SIZE as u64) + 123,
        TELEGRAM_DOWNLOAD_CHUNK_SIZE,
    );
    assert_eq!(skip, 1);
    assert_eq!(discard, 123);

    // Full payload is 10 bytes split into two 5-byte chunks; resume at offset 3 (discard 3 bytes of chunk 0)
    let mut source = MockChunkSource {
        chunks: vec![b"01234".to_vec(), b"56789".to_vec()],
        total: 10,
        idx: 0,
    };
    let mut sink = RecordingSink {
        info: None,
        total: None,
        written: Vec::new(),
        cancel_after_chunks: None,
        chunks_seen: 0,
    };
    let info = stream_chunk_source_to_sink(&mut source, 3, 3, &mut sink).unwrap();
    assert_eq!(info.status, 206);
    assert_eq!(info.content_length, Some(7));
    assert_eq!(info.content_range.as_deref(), Some("bytes 3-9/10"));
    assert_eq!(sink.total, Some(10));
    assert_eq!(sink.written, b"3456789");

    // Verify cancellation stops cleanly between chunks
    let mut source2 = MockChunkSource {
        chunks: vec![b"abc".to_vec(), b"def".to_vec()],
        total: 6,
        idx: 0,
    };
    let mut sink2 = RecordingSink {
        info: None,
        total: None,
        written: Vec::new(),
        cancel_after_chunks: Some(1),
        chunks_seen: 0,
    };
    let err = stream_chunk_source_to_sink(&mut source2, 0, 0, &mut sink2).unwrap_err();
    assert!(matches!(
        err,
        getter_operations::download::RuntimeDownloadTransportError::Canceled
    ));
    assert_eq!(sink2.written, b"abc");
}

#[test]
fn api_credentials_strictly_require_user_input_and_never_leak_in_rpc() {
    // Hard rule: never built-in, must validate positive api_id and non-empty api_hash
    assert!(validate_api_credentials("", "abc").is_err());
    assert!(validate_api_credentials("0", "abc").is_err());
    assert!(validate_api_credentials("-5", "abc").is_err());
    assert!(validate_api_credentials("notanumber", "abc").is_err());
    assert!(validate_api_credentials("12345", "   ").is_err());
    assert_eq!(
        validate_api_credentials("12345", "deadbeef").unwrap(),
        (12345, "deadbeef".to_owned())
    );

    // Session JSON roundtrip
    let session = SecretBackedSession::default();
    let exported = session.export_json().unwrap();
    let restored = SecretBackedSession::from_json(&exported).unwrap();
    assert_eq!(restored.export_json().unwrap().len(), exported.len());

    // RPC status never leaks raw api_id, api_hash, or session data
    let dir = TempDir::new().unwrap();
    let store = Arc::new(InMemorySecretStore::new());
    store.put(TELEGRAM_API_ID_SECRET_REF, "98765432").unwrap();
    store
        .put(TELEGRAM_API_HASH_SECRET_REF, "super_secret_hash_xyz")
        .unwrap();
    store.put(TELEGRAM_SESSION_SECRET_REF, &exported).unwrap();
    provider_secrets::register_secret_store_for_data_dir(dir.path(), store.clone());

    let status_raw = getter_operations::handle_json_rpc_at(
        dir.path(),
        &json!({ "jsonrpc": "2.0", "id": 1, "method": "telegram.auth.status", "params": {} })
            .to_string(),
    );
    assert!(!status_raw.contains("98765432"));
    assert!(!status_raw.contains("super_secret_hash_xyz"));
    assert!(!status_raw.contains("dc_options"));
    let status: Value = serde_json::from_str(&status_raw).unwrap();
    assert_eq!(status["result"]["authorized"], true);
    assert_eq!(status["result"]["has_api_credentials"], true);
    assert_eq!(status["result"]["guide_url"], TELEGRAM_MY_APPS_URL);

    // start_phone rejects missing credentials cleanly without hitting network
    let bad_start: Value = serde_json::from_str(&getter_operations::handle_json_rpc_at(
        dir.path(),
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "telegram.auth.start_phone",
            "params": { "api_id": "", "api_hash": "", "phone": "+8613800138000" }
        })
        .to_string(),
    ))
    .unwrap();
    assert!(bad_start.get("error").is_some());
    assert!(bad_start["error"]["message"]
        .as_str()
        .unwrap()
        .contains(TELEGRAM_MY_APPS_URL));

    // logout clears session from SecretStore
    let logout: Value = serde_json::from_str(&getter_operations::handle_json_rpc_at(
        dir.path(),
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "telegram.auth.logout",
            "params": { "clear_api_credentials": true }
        })
        .to_string(),
    ))
    .unwrap();
    assert_eq!(logout["result"]["status"], "logged_out");
    assert!(!store.has(TELEGRAM_SESSION_SECRET_REF).unwrap());
    assert!(!store.has(TELEGRAM_API_ID_SECRET_REF).unwrap());
    assert!(!store.has(TELEGRAM_API_HASH_SECRET_REF).unwrap());
}

#[test]
fn human_size_and_default_version_extraction() {
    assert_eq!(parse_human_size_bytes("512 B"), Some(512));
    assert_eq!(parse_human_size_bytes("12.5 KB"), Some(12800));
    assert_eq!(parse_human_size_bytes("2 MB"), Some(2 * 1024 * 1024));
    assert_eq!(
        extract_version("LSPosed-v1.9.3-7244-zygisk-release.zip", "", None).as_deref(),
        Some("1.9.3-7244-zygisk")
    );
}
