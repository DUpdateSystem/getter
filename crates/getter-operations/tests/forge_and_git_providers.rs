#![cfg(feature = "lua")]

use getter_core::autogen::{InstalledInventory, InstalledInventoryItem};
use getter_core::provider_setup::{InMemorySecretStore, SecretStore};
use getter_core::remediation::SourceErrorInput;
use getter_core::runtime::GetterRuntime;
use getter_core::{PackageId, RepositoryId, RepositoryPriority};
use getter_operations::app::check_app;
use getter_operations::download::{
    RuntimeDownloadResponseInfo, RuntimeDownloadSink, RuntimeDownloadTransport,
    RuntimeDownloadTransportRequest, UreqRuntimeDownloadTransport,
};
use getter_operations::git::{
    archive_remote_tag_to_zip, build_git_archive_url, build_git_archive_url_with_source,
    list_remote_tags, load_git_auth_options, load_git_ssh_key_registry, normalize_git_remote_uri,
    parse_git_archive_url, parse_scp_git_uri, repo_name_from_git_uri,
    resolve_git_auth_options_for_source, save_git_ssh_key_registry, EphemeralSshAuthGuard,
    GitAuthOptions, GitError, GitSshKeyCandidate, GitSshKeyEntry,
};
use getter_operations::permissions::grant;
use getter_operations::provider_secrets::{
    register_secret_store_for_data_dir, CODEBERG_TOKEN_SECRET_REF, GITEA_TOKEN_SECRET_REF,
    GIT_PASSWORD_SECRET_REF, GIT_SSH_KEY_SECRET_REF, GIT_SSH_PASSPHRASE_SECRET_REF,
    GIT_USERNAME_SECRET_REF,
};
use getter_operations::provider_setup_host::ProviderSetupHost;
use getter_storage::{StoredPackageResolution, TrackedPackageUpsert};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::Command;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::thread;

fn git_cli(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .env("GIT_TERMINAL_PROMPT", "0")
        .args(["-C"])
        .arg(dir)
        .args(args)
        .output()
        .expect("spawn git for test fixture");
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_bare_tagged_repo() -> (tempfile::TempDir, String) {
    let root = tempfile::tempdir().unwrap();
    let bare = root.path().join("sample-tool.git");
    let work = root.path().join("work");
    fs::create_dir_all(&bare).unwrap();
    fs::create_dir_all(&work).unwrap();
    git_cli(&bare, &["init", "--bare", "-b", "main"]);
    git_cli(&work, &["init", "-b", "main"]);
    git_cli(&work, &["config", "user.name", "Tester"]);
    git_cli(&work, &["config", "user.email", "tester@example.invalid"]);
    git_cli(&work, &["remote", "add", "origin", bare.to_str().unwrap()]);

    // v0.1.0 (lightweight)
    fs::write(work.join("README.md"), "version 0.1.0\n").unwrap();
    fs::write(work.join("old.txt"), "only in 0.1.0\n").unwrap();
    git_cli(&work, &["add", "."]);
    git_cli(&work, &["commit", "-m", "v0.1.0"]);
    git_cli(&work, &["tag", "v0.1.0"]);
    git_cli(&work, &["tag", "archive-note"]);

    // v0.2.0 (annotated)
    fs::remove_file(work.join("old.txt")).unwrap();
    fs::write(work.join("README.md"), "version 0.2.0\n").unwrap();
    git_cli(&work, &["add", "-A"]);
    git_cli(&work, &["commit", "-m", "v0.2.0"]);
    git_cli(&work, &["tag", "-a", "v0.2.0", "-m", "Release 0.2.0"]);

    // v1.0.0 (annotated, nested file + executable script)
    fs::create_dir_all(work.join("bin")).unwrap();
    fs::write(work.join("README.md"), "version 1.0.0\n").unwrap();
    let script_path = work.join("bin/run.sh");
    fs::write(&script_path, "#!/bin/sh\necho hello\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    git_cli(&work, &["add", "-A"]);
    git_cli(&work, &["commit", "-m", "v1.0.0"]);
    git_cli(&work, &["tag", "-a", "v1.0.0", "-m", "Release 1.0.0"]);

    // v2.0.0-rc1 (prerelease)
    fs::write(work.join("README.md"), "version 2.0.0-rc1\n").unwrap();
    git_cli(&work, &["add", "-A"]);
    git_cli(&work, &["commit", "-m", "v2.0.0-rc1"]);
    git_cli(&work, &["tag", "v2.0.0-rc1"]);

    git_cli(&work, &["push", "-u", "origin", "main", "--tags"]);

    let uri = format!("file://{}", bare.display());
    (root, uri)
}

fn register_test_package(data_dir: &Path, package_id: &str, lua_body: &str) -> PackageId {
    let repo_id = RepositoryId::new("autogen").unwrap();
    let repo_root = data_dir.join("repo").join("autogen");
    let pkg_dir = repo_root.join(package_id);
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(
        pkg_dir.join("metadata.jsonc"),
        r#"{ "type": "android:app", "display_name": "Test App", "android": { "package_name": "com.example.test" }, "lua": { "9999.lua": { "permission": ["allow_free_network"] } } }"#,
    )
    .unwrap();
    fs::write(pkg_dir.join("9999.lua"), lua_body).unwrap();

    getter_operations::text_state_store::upsert_repository(
        data_dir,
        &repo_id,
        Some(&repo_root),
        Some(RepositoryPriority::new(10)),
        None,
        false,
    )
    .unwrap();
    let pkg_id: PackageId = package_id.parse().unwrap();
    getter_operations::text_state_store::upsert_tracked_package(
        data_dir,
        &TrackedPackageUpsert {
            package_id: pkg_id.clone(),
            enabled: true,
            favorite: false,
            pin_version: None,
            invalid_version_regex: None,
            include_version_regex: None,
            repository_id: Some(repo_id),
            package_resolution: StoredPackageResolution::GenerateLocalPackage,
        },
    )
    .unwrap();
    pkg_id
}

struct VecSink {
    bytes: Vec<u8>,
    total: Option<u64>,
    info: Option<RuntimeDownloadResponseInfo>,
}

impl VecSink {
    fn new() -> Self {
        Self {
            bytes: Vec::new(),
            total: None,
            info: None,
        }
    }
}

impl RuntimeDownloadSink for VecSink {
    fn set_total_bytes(&mut self, total_bytes: Option<u64>) -> Result<(), String> {
        self.total = total_bytes;
        Ok(())
    }

    fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), String> {
        self.bytes.extend_from_slice(chunk);
        Ok(())
    }

    fn begin_response(&mut self, info: &RuntimeDownloadResponseInfo) -> Result<(), String> {
        self.info = Some(info.clone());
        Ok(())
    }
}

struct MockGiteaServer {
    base_url: String,
    headers: Arc<Mutex<Vec<String>>>,
    hits: Arc<AtomicUsize>,
    handle: thread::JoinHandle<()>,
}

fn spawn_mock_gitea_server(
    expected_requests: usize,
    body_json: String,
    etag: &'static str,
) -> MockGiteaServer {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let captured_headers = Arc::new(Mutex::new(Vec::new()));
    let hit_count = Arc::new(AtomicUsize::new(0));
    let cap_clone = Arc::clone(&captured_headers);
    let hits_clone = Arc::clone(&hit_count);

    let handle = thread::spawn(move || {
        for _ in 0..expected_requests {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let has_if_none_match = req
                .lines()
                .any(|l| l.to_ascii_lowercase().starts_with("if-none-match:") && l.contains(etag));
            cap_clone.lock().unwrap().push(req);
            hits_clone.fetch_add(1, Ordering::SeqCst);

            let response = if has_if_none_match {
                format!(
                    "HTTP/1.1 304 Not Modified\r\nETag: \"{etag}\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                )
            } else {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: \"{etag}\"\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body_json.len(),
                    body_json
                )
            };
            let _ = stream.write_all(response.as_bytes());
        }
    });

    MockGiteaServer {
        base_url: format!("http://127.0.0.1:{}", addr.port()),
        headers: captured_headers,
        hits: hit_count,
        handle,
    }
}

#[test]
fn codeberg_and_gitea_releases_support_etag_304_pat_and_zipball_fallback() {
    let releases_json = r#"[
      {
        "tag_name": "v2.0.0-draft",
        "name": "Draft",
        "body": "skip me",
        "draft": true,
        "prerelease": false,
        "assets": [{"name": "app.apk", "browser_download_url": "https://codeberg.org/org/app/releases/download/v2.0.0-draft/app.apk", "size": 100}]
      },
      {
        "tag_name": "v1.2.0",
        "name": "v1.2.0",
        "body": "Binary release notes",
        "draft": false,
        "prerelease": false,
        "zipball_url": "https://codeberg.org/org/app/archive/v1.2.0.zip",
        "assets": [
          {"name": "app-v1.2.0.apk", "browser_download_url": "https://codeberg.org/org/app/releases/download/v1.2.0/app-v1.2.0.apk", "size": 4096}
        ]
      },
      {
        "tag_name": "v1.1.0",
        "name": "v1.1.0",
        "body": "Source-only release",
        "draft": false,
        "prerelease": false,
        "zipball_url": "https://codeberg.org/org/app/archive/v1.1.0.zip",
        "assets": []
      }
    ]"#.to_owned();

    let MockGiteaServer {
        base_url,
        headers,
        hits,
        handle,
    } = spawn_mock_gitea_server(2, releases_json, "gitea-etag-1");

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();

    grant(&data_dir, "allow_free_network").unwrap();
    grant(&data_dir, "source:codeberg").unwrap();
    grant(&data_dir, "network:host:codeberg.org").unwrap();
    grant(&data_dir, "network:host:127.0.0.1").unwrap();

    let store = Arc::new(InMemorySecretStore::default());
    store
        .put(CODEBERG_TOKEN_SECRET_REF, "cb_secret_token_123")
        .unwrap();
    register_secret_store_for_data_dir(&data_dir, store);

    let lua = format!(
        r#"#!/bin/upa-lua v1
local gitea = require("luaclass.gitea_releases")
return gitea.package {{
  name = "Codeberg App",
  provider = "codeberg",
  owner = "org",
  repo = "app",
  web_base_url = "{base_url}",
}}
"#
    );
    let pkg_id = register_test_package(&data_dir, "android/com.example.cb", &lua);
    let mut runtime = GetterRuntime::new();

    // First check: HTTP 200 with Authorization: token ...
    let first = check_app(
        &mut runtime,
        &data_dir,
        InstalledInventory::new(vec![InstalledInventoryItem::AndroidPackage {
            package_name: "com.example.test".to_owned(),
            label: Some("Test".to_owned()),
            version_name: Some("0.0.1".to_owned()),
            version_code: Some(1),
        }]),
        &pkg_id,
    )
    .unwrap();
    assert_eq!(first.app.latest_version.as_deref(), Some("v1.2.0"));
    assert!(
        first.action.is_some(),
        "expected download action for v1.2.0"
    );

    // Second check: sends If-None-Match and revalidates via 304 Not Modified
    let second = check_app(
        &mut runtime,
        &data_dir,
        InstalledInventory::new(vec![InstalledInventoryItem::AndroidPackage {
            package_name: "com.example.test".to_owned(),
            label: Some("Test".to_owned()),
            version_name: Some("0.0.1".to_owned()),
            version_code: Some(1),
        }]),
        &pkg_id,
    )
    .unwrap();
    assert_eq!(second.app.latest_version.as_deref(), Some("v1.2.0"));
    assert_eq!(hits.load(Ordering::SeqCst), 2);

    handle.join().unwrap();
    let reqs = headers.lock().unwrap();
    assert!(
        reqs[0]
            .to_ascii_lowercase()
            .contains("authorization: token cb_secret_token_123"),
        "expected Authorization: token header, got:\n{}",
        reqs[0]
    );
    assert!(
        reqs[1].to_ascii_lowercase().contains("if-none-match:"),
        "expected If-None-Match on second request, got:\n{}",
        reqs[1]
    );
}

#[test]
fn git_tags_provider_lists_ranks_and_downloads_verified_zip_archive() {
    let (_fixture_dir, bare_uri) = init_bare_tagged_repo();

    // 1. Direct tag listing & annotated tag peeling
    let tags = list_remote_tags(&bare_uri).unwrap();
    let names: Vec<&str> = tags.iter().map(|t| t.name.as_str()).collect();
    assert!(names.contains(&"v0.1.0"));
    assert!(names.contains(&"v0.2.0"));
    assert!(names.contains(&"v1.0.0"));
    let v1_tag = tags.iter().find(|t| t.name == "v1.0.0").unwrap();
    assert!(
        v1_tag.peeled_oid.is_some(),
        "annotated tag v1.0.0 must be peeled"
    );

    // 2. Direct archive_remote_tag_to_zip check
    let mut direct_buf = Cursor::new(Vec::new());
    let outcome = archive_remote_tag_to_zip(
        &bare_uri,
        "v1.0.0",
        Some("sample-tool-v1.0.0"),
        &mut direct_buf,
        None,
    )
    .unwrap();
    assert_eq!(outcome.tag, "v1.0.0");
    assert_eq!(outcome.entry_count, 2);

    // 3. End-to-end check_app via luaclass.git_tags
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    fs::create_dir_all(&data_dir).unwrap();
    grant(&data_dir, "allow_free_network").unwrap();
    grant(&data_dir, "source:git").unwrap();

    let lua = format!(
        r#"#!/bin/upa-lua v1
local git_tags = require("luaclass.git_tags")
return git_tags.package {{
  name = "Sample Tool",
  url = "{bare_uri}",
}}
"#
    );
    let pkg_id = register_test_package(&data_dir, "android/com.example.gittool", &lua);
    let mut runtime = GetterRuntime::new();
    let checked = check_app(
        &mut runtime,
        &data_dir,
        InstalledInventory::new(vec![InstalledInventoryItem::AndroidPackage {
            package_name: "com.example.test".to_owned(),
            label: Some("Test".to_owned()),
            version_name: Some("0.0.1".to_owned()),
            version_code: Some(1),
        }]),
        &pkg_id,
    )
    .unwrap();

    // v2.0.0-rc1 (prerelease) and archive-note (non-version) filtered out; v1.0.0 ranked first!
    assert_eq!(checked.app.latest_version.as_deref(), Some("v1.0.0"));
    assert!(
        checked.action.is_some(),
        "expected download action for v1.0.0"
    );
    let archive_download_url_owned =
        build_git_archive_url(&bare_uri, "v1.0.0", Some("Sample Tool-v1.0.0"));
    let archive_download_url = archive_download_url_owned.as_str();
    assert!(archive_download_url.starts_with("getter-git-archive://tag?"));

    // 4. Download the artifact URL through UreqRuntimeDownloadTransport and verify zip contents!
    let transport = UreqRuntimeDownloadTransport::for_data_dir(&data_dir).unwrap();
    let mut sink = VecSink::new();
    let info = transport
        .fetch_resumable(
            &RuntimeDownloadTransportRequest {
                url: archive_download_url,
            },
            None,
            &mut sink,
        )
        .unwrap();
    assert_eq!(info.status, 200);
    assert_eq!(sink.total, Some(sink.bytes.len() as u64));

    let mut archive = zip::ZipArchive::new(Cursor::new(sink.bytes)).unwrap();
    assert_eq!(archive.len(), 2);

    let mut readme = String::new();
    archive
        .by_name("Sample Tool-v1.0.0/README.md")
        .unwrap()
        .read_to_string(&mut readme)
        .unwrap();
    assert_eq!(readme, "version 1.0.0\n");

    let mut script = String::new();
    archive
        .by_name("Sample Tool-v1.0.0/bin/run.sh")
        .unwrap()
        .read_to_string(&mut script)
        .unwrap();
    assert_eq!(script, "#!/bin/sh\necho hello\n");

    // Verify old.txt from v0.1.0 is NOT in v1.0.0 archive
    assert!(archive.by_name("Sample Tool-v1.0.0/old.txt").is_err());
}

#[test]
fn git_auth_scp_ssh_https_redaction_and_ephemeral_key_cleanup() {
    assert_eq!(
        parse_scp_git_uri("git@codeberg.org:owner/project.git").as_deref(),
        Some("ssh://git@codeberg.org/owner/project.git")
    );
    assert_eq!(
        normalize_git_remote_uri("git@example.com:team/tool.git").unwrap(),
        "ssh://git@example.com/team/tool.git"
    );
    assert_eq!(
        normalize_git_remote_uri("ssh://git@example.com:2222/team/tool.git").unwrap(),
        "ssh://git@example.com:2222/team/tool.git"
    );
    assert_eq!(
        repo_name_from_git_uri("git@example.com:team/tool.git"),
        "tool"
    );
    let archive_url = build_git_archive_url(
        "git@example.com:team/tool.git",
        "v1.0.0",
        Some("tool-v1.0.0"),
    );
    let parsed = parse_git_archive_url(&archive_url).unwrap().unwrap();
    assert_eq!(parsed.remote_url, "git@example.com:team/tool.git");
    assert_eq!(parsed.tag, "v1.0.0");

    let auth = GitAuthOptions {
        https_username: Some("alice".to_owned()),
        https_password: Some("s3cr3t-pass".to_owned()),
        ssh_keys: vec![GitSshKeyCandidate {
            key_ref: "git.ssh_key.test".to_owned(),
            private_key: "-----BEGIN OPENSSH PRIVATE KEY-----\nSECRETKEYDATA\n-----END OPENSSH PRIVATE KEY-----".to_owned(),
            passphrase: Some("key-passphrase".to_owned()),
        }],
    };
    let dbg = format!("{auth:?}");
    assert!(!dbg.contains("alice"));
    assert!(!dbg.contains("s3cr3t-pass"));
    assert!(!dbg.contains("SECRETKEYDATA"));
    assert!(!dbg.contains("key-passphrase"));

    assert!(auth
        .https_basic_auth_header_for_uri("https://git.example.com/org/repo.git")
        .unwrap()
        .starts_with("Basic "));
    assert!(auth
        .https_basic_auth_header_for_uri("http://127.0.0.1:8080/org/repo.git")
        .is_some());
    assert!(auth
        .https_basic_auth_header_for_uri("http://git.example.com/org/repo.git")
        .is_none());

    let dir_path;
    let key_path;
    {
        let guard = EphemeralSshAuthGuard::create(
            "-----BEGIN OPENSSH PRIVATE KEY-----\nTESTKEY\n-----END OPENSSH PRIVATE KEY-----",
            Some("my-pass"),
        )
        .unwrap();
        dir_path = guard.dir_path().to_path_buf();
        key_path = guard.key_path().to_path_buf();
        assert!(key_path.exists());
        assert!(Path::new(guard.ssh_command()).exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let key_mode = fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(key_mode, 0o600, "SSH private key must be chmod 0600");
            let dir_mode = fs::metadata(&dir_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "SSH temp dir must be chmod 0700");
        }
    }
    assert!(!key_path.exists());
    assert!(!dir_path.exists());

    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(InMemorySecretStore::default());
    store.put(GIT_USERNAME_SECRET_REF, "bob").unwrap();
    store.put(GIT_PASSWORD_SECRET_REF, "tok123").unwrap();
    store
        .put(
            GIT_SSH_KEY_SECRET_REF,
            "-----BEGIN OPENSSH PRIVATE KEY-----\nLINE1\nLINE2\n-----END OPENSSH PRIVATE KEY-----",
        )
        .unwrap();
    store.put(GIT_SSH_PASSPHRASE_SECRET_REF, "pass456").unwrap();
    store.put(GITEA_TOKEN_SECRET_REF, "gt_tok").unwrap();
    register_secret_store_for_data_dir(tmp.path(), store);

    let loaded = load_git_auth_options(Some(tmp.path()));
    assert_eq!(loaded.https_username.as_deref(), Some("bob"));
    assert_eq!(loaded.https_password.as_deref(), Some("tok123"));
    assert_eq!(loaded.ssh_keys.len(), 1);
    assert!(loaded.ssh_keys[0].private_key.contains("LINE1\nLINE2"));
    assert_eq!(loaded.ssh_keys[0].passphrase.as_deref(), Some("pass456"));
}

#[test]
fn ssh_key_registry_binds_source_ids_with_multi_key_order_and_strict_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path();
    let store = Arc::new(InMemorySecretStore::default());
    store
        .put(
            "git.ssh_key.work_a",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nWORK_A\n-----END OPENSSH PRIVATE KEY-----",
        )
        .unwrap();
    store
        .put(
            "git.ssh_key.work_b",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nWORK_B\n-----END OPENSSH PRIVATE KEY-----",
        )
        .unwrap();
    store
        .put(
            "git.ssh_key.shared",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nSHARED\n-----END OPENSSH PRIVATE KEY-----",
        )
        .unwrap();
    store
        .put(
            GIT_SSH_KEY_SECRET_REF,
            "-----BEGIN OPENSSH PRIVATE KEY-----\nLEGACY_SHARED\n-----END OPENSSH PRIVATE KEY-----",
        )
        .unwrap();
    register_secret_store_for_data_dir(data_dir, store.clone());

    let entries = vec![
        GitSshKeyEntry {
            id: "work-a".to_owned(),
            label: "Work Account A".to_owned(),
            source_ids: vec!["git:company".to_owned()],
            secret_ref: "git.ssh_key.work_a".to_owned(),
            passphrase_ref: None,
        },
        GitSshKeyEntry {
            id: "work-b".to_owned(),
            label: "Work Account B".to_owned(),
            source_ids: vec!["git:company".to_owned()],
            secret_ref: "git.ssh_key.work_b".to_owned(),
            passphrase_ref: None,
        },
        GitSshKeyEntry {
            id: "shared".to_owned(),
            label: "Global Key".to_owned(),
            source_ids: vec!["all".to_owned()],
            secret_ref: "git.ssh_key.shared".to_owned(),
            passphrase_ref: None,
        },
    ];
    save_git_ssh_key_registry(data_dir, &entries).unwrap();
    let reloaded = load_git_ssh_key_registry(data_dir).unwrap();
    assert_eq!(reloaded, entries);

    // Registry file never contains plaintext keys
    let raw_json = fs::read_to_string(data_dir.join("etc/git_ssh_keys.json")).unwrap();
    assert!(!raw_json.contains("WORK_A"));
    assert!(!raw_json.contains("SHARED"));

    // Source "git:company" (non-isolated) resolves work_a, work_b first, then "all" + legacy
    let company_auth = resolve_git_auth_options_for_source(
        Some(data_dir),
        "git@git.company.com:team/app.git",
        Some("git:company"),
        None,
        false,
    )
    .unwrap();
    let refs: Vec<&str> = company_auth
        .ssh_keys
        .iter()
        .map(|k| k.key_ref.as_str())
        .collect();
    assert_eq!(
        refs,
        vec![
            "git.ssh_key.work_a",
            "git.ssh_key.work_b",
            "git.ssh_key.shared",
            "git.ssh_key",
        ]
    );

    // Source "git:company" with isolated_ssh_keys = true ONLY gets work_a & work_b
    let isolated_company = resolve_git_auth_options_for_source(
        Some(data_dir),
        "git@git.company.com:team/app.git",
        Some("git:company"),
        None,
        true,
    )
    .unwrap();
    let iso_refs: Vec<&str> = isolated_company
        .ssh_keys
        .iter()
        .map(|k| k.key_ref.as_str())
        .collect();
    assert_eq!(iso_refs, vec!["git.ssh_key.work_a", "git.ssh_key.work_b"]);

    // Another source "git:personal" does NOT get work_a/work_b; gets shared "all" + legacy
    let personal = resolve_git_auth_options_for_source(
        Some(data_dir),
        "git@codeberg.org:me/app.git",
        Some("git:personal"),
        None,
        false,
    )
    .unwrap();
    let personal_refs: Vec<&str> = personal
        .ssh_keys
        .iter()
        .map(|k| k.key_ref.as_str())
        .collect();
    assert_eq!(personal_refs, vec!["git.ssh_key.shared", "git.ssh_key"]);

    // Strict isolation: isolated source with no bound key NEVER falls back to "all"
    let err = resolve_git_auth_options_for_source(
        Some(data_dir),
        "git@secret.example.com:org/repo.git",
        Some("git:unconfigured"),
        None,
        true,
    )
    .unwrap_err();
    assert!(matches!(err, GitError::MissingIsolatedSshKey { .. }));

    // Explicit ssh_key_ref missing NEVER falls back to shared key
    let err2 = resolve_git_auth_options_for_source(
        Some(data_dir),
        "git@secret.example.com:org/repo.git",
        None,
        Some("git.ssh_key.does_not_exist"),
        false,
    )
    .unwrap_err();
    assert!(matches!(err2, GitError::InvalidUri { .. }));

    // Explicit host-scoped ssh_key_ref MUST NOT be usable against a different host
    store
        .put(
            "git.host.git_company_com.ssh_key",
            "-----BEGIN OPENSSH PRIVATE KEY-----
HOST_KEY
-----END OPENSSH PRIVATE KEY-----",
        )
        .unwrap();
    let cross_host_err = resolve_git_auth_options_for_source(
        Some(data_dir),
        "git@attacker.example:org/repo.git",
        None,
        Some("git.host.git_company_com.ssh_key"),
        false,
    )
    .unwrap_err();
    assert!(matches!(cross_host_err, GitError::InvalidUri { .. }));

    let same_host_ok = resolve_git_auth_options_for_source(
        Some(data_dir),
        "git@git.company.com:org/repo.git",
        None,
        Some("git.host.git_company_com.ssh_key"),
        false,
    )
    .unwrap();
    assert_eq!(
        same_host_ok
            .ssh_keys
            .iter()
            .map(|k| k.key_ref.as_str())
            .collect::<Vec<_>>(),
        vec!["git.host.git_company_com.ssh_key"]
    );

    // Explicit registry-scoped ssh_key_ref MUST NOT be usable against an unauthorized host/source
    let cross_source_err = resolve_git_auth_options_for_source(
        Some(data_dir),
        "git@attacker.example:org/repo.git",
        None,
        Some("git.ssh_key.work_a"),
        false,
    )
    .unwrap_err();
    assert!(matches!(cross_source_err, GitError::InvalidUri { .. }));

    let matching_source_ok = resolve_git_auth_options_for_source(
        Some(data_dir),
        "git@git.company.com:team/app.git",
        Some("git:company"),
        Some("git.ssh_key.work_a"),
        false,
    )
    .unwrap();
    assert_eq!(
        matching_source_ok
            .ssh_keys
            .iter()
            .map(|k| k.key_ref.as_str())
            .collect::<Vec<_>>(),
        vec!["git.ssh_key.work_a"]
    );

    // Explicit refs that are not listed in the registry are denied by default.
    store
        .put(
            "git.ssh_key.unlisted",
            "-----BEGIN OPENSSH PRIVATE KEY-----
UNLISTED
-----END OPENSSH PRIVATE KEY-----",
        )
        .unwrap();
    let unlisted_err = resolve_git_auth_options_for_source(
        Some(data_dir),
        "git@attacker.example:org/repo.git",
        Some("other"),
        Some("git.ssh_key.unlisted"),
        true,
    )
    .unwrap_err();
    assert!(matches!(unlisted_err, GitError::InvalidUri { .. }));

    // The shared git.ssh_key stays usable as an explicit ref only when isolation is off.
    let shared_ok = resolve_git_auth_options_for_source(
        Some(data_dir),
        "git@git.company.com:team/app.git",
        None,
        Some("git.ssh_key"),
        false,
    )
    .unwrap();
    assert_eq!(
        shared_ok
            .ssh_keys
            .iter()
            .map(|k| k.key_ref.as_str())
            .collect::<Vec<_>>(),
        vec!["git.ssh_key"]
    );
    let shared_isolated_err = resolve_git_auth_options_for_source(
        Some(data_dir),
        "git@git.company.com:team/app.git",
        None,
        Some("git.ssh_key"),
        true,
    )
    .unwrap_err();
    assert!(matches!(shared_isolated_err, GitError::InvalidUri { .. }));

    // Host-scoped refs require a remote URI, even when the key itself exists.
    let empty_uri_err = resolve_git_auth_options_for_source(
        Some(data_dir),
        "",
        None,
        Some("git.host.git_company_com.ssh_key"),
        false,
    )
    .unwrap_err();
    assert!(matches!(empty_uri_err, GitError::InvalidUri { .. }));

    // Archive URL preserves source_id & isolated_ssh_keys
    let url = build_git_archive_url_with_source(
        "git@git.company.com:team/app.git",
        "v1.0.0",
        Some("app-v1.0.0"),
        Some("git:company"),
        None,
        true,
    );
    let parsed = parse_git_archive_url(&url).unwrap().unwrap();
    assert_eq!(parsed.source_id.as_deref(), Some("git:company"));
    assert!(parsed.isolated_ssh_keys);
}

#[test]
fn setup_scripts_for_codeberg_gitea_and_git_validate_and_remediate() {
    let tmp = tempfile::tempdir().unwrap();
    let host = ProviderSetupHost::new(Some(tmp.path().to_path_buf()));

    for provider_id in ["codeberg", "gitea", "git"] {
        let desc = host.describe(provider_id).unwrap();
        assert_eq!(desc.provider_id, provider_id);
        let status = host.status(provider_id).unwrap();
        assert_eq!(status.provider_id, provider_id);
    }

    for (provider_id, expected_code) in [
        ("codeberg", "codeberg.auth_required"),
        ("gitea", "gitea.auth_required"),
        ("git", "git.auth_required"),
    ] {
        let err = SourceErrorInput {
            kind: "auth_required".to_owned(),
            status: Some(401),
            host: Some("codeberg.org".to_owned()),
            message: "HTTP 401".to_owned(),
            retry_after_sec: None,
            has_stale_cache: false,
        };
        let rem = host
            .evaluate_on_error(provider_id, &err, Some("zh-Hans"))
            .expect("expected remediation");
        assert_eq!(rem.code, expected_code);
        assert!(rem.title.resolve(Some("zh-Hans")).is_some());
        assert!(rem.title.resolve(Some("en-US")).is_some());
    }
}
