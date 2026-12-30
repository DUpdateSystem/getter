//! Every getter HTTP client honors `http_proxy` / `https_proxy` from the data
//! dir config, using the data dir recorded by the TLS entry points.
//!
//! Each scenario runs in its own child process (a re-exec of this test binary)
//! so the process-wide recorded data dir and proxy environment variables never
//! leak into other tests.

use getter_operations::http_agent::{
    getter_http_agent, getter_http_agent_with_proxy, HttpProxyConfig,
};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const CHILD_ENV: &str = "GETTER_MAKE_CONF_PROXY_TEST_CHILD";

const PROXY_ENV: &[&str] = &[
    "ALL_PROXY",
    "all_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "NO_PROXY",
    "no_proxy",
];

/// Minimal HTTP forward proxy that records CONNECT targets / request lines and
/// answers tunneled requests with the body `proxy`.
struct FakeProxy {
    port: u16,
    seen: Arc<Mutex<Vec<String>>>,
}

impl FakeProxy {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&seen);
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let log = Arc::clone(&log);
                std::thread::spawn(move || {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                    let mut chunk = [0u8; 1024];
                    let mut read_head = |stream: &mut std::net::TcpStream| {
                        let mut buf = Vec::new();
                        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            match stream.read(&mut chunk) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        String::from_utf8_lossy(&buf).into_owned()
                    };
                    let head = read_head(&mut stream);
                    let target = head
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("")
                        .to_owned();
                    log.lock().unwrap().push(target);
                    if head.starts_with("CONNECT ") {
                        let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
                        let _ = read_head(&mut stream);
                    }
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nproxy",
                    );
                });
            }
        });
        Self { port, seen }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn hits(&self) -> Vec<String> {
        self.seen.lock().unwrap().clone()
    }
}

fn data_dir_with_conf(conf: &str) -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(tmp.path().join("etc/portage")).unwrap();
    std::fs::write(tmp.path().join("etc/portage/make.conf.lua"), conf).unwrap();
    tmp
}

fn get(agent: &ureq::Agent, url: &str) -> Result<String, String> {
    agent
        .get(url)
        .call()
        .map_err(|e| e.to_string())?
        .body_mut()
        .read_to_string()
        .map_err(|e| e.to_string())
}

fn proxy_of(agent: &ureq::Agent) -> Option<(String, u16)> {
    agent
        .config()
        .proxy()
        .map(|p| (p.host().to_owned(), p.port()))
}

fn record(dir: &std::path::Path) {
    getter_operations::tls_policy::set_config_data_dir(dir);
}

/// Runs `scenario` in a child process with proxy env vars cleared.
fn in_child(name: &str, scenario: fn()) {
    if std::env::var(CHILD_ENV).as_deref() == Ok(name) {
        scenario();
        // Skip the test harness shutdown paths; the scenario passed.
        std::process::exit(0);
    }
    if std::env::var(CHILD_ENV).is_ok() {
        return;
    }
    let mut command = Command::new(std::env::current_exe().unwrap());
    command
        .args([name, "--exact", "--nocapture"])
        .env(CHILD_ENV, name);
    for var in PROXY_ENV {
        command.env_remove(var);
    }
    let output = command.output().unwrap();
    assert!(
        String::from_utf8_lossy(&output.stdout).contains("running 1 test"),
        "child scenario {name} did not run"
    );
    assert!(
        output.status.success(),
        "child scenario {name} failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn plain_agent_scenario() {
    let proxy = FakeProxy::start();
    let dir = data_dir_with_conf(&format!("http_proxy = \"{}\"\n", proxy.url()));

    // Nothing recorded yet: unchanged default behavior.
    assert_eq!(proxy_of(&getter_http_agent(None)), None);

    // Entry point records the data dir (CLI command, JSON-RPC request).
    record(dir.path());
    let agent = getter_http_agent(Some(Duration::from_secs(5)));
    if cfg!(feature = "lua") {
        assert_eq!(
            get(&agent, "http://fdroid.example.invalid/repo/index.xml").unwrap(),
            "proxy"
        );
        let hits = proxy.hits();
        assert!(
            matches!(
                hits.as_slice(),
                [t] if t == "fdroid.example.invalid:80"
                    || t == "http://fdroid.example.invalid/repo/index.xml"
            ),
            "unexpected proxy hits: {hits:?}"
        );

        // Runtime config change applies to the next client.
        std::fs::write(dir.path().join("etc/portage/make.conf.lua"), "").unwrap();
        assert_eq!(proxy_of(&getter_http_agent(None)), None);
    } else {
        // Without the lua feature make.conf.lua is not read.
        assert_eq!(proxy_of(&agent), None);
    }

    // Downloads built for a data dir use the same proxy.
    std::fs::write(
        dir.path().join("etc/portage/make.conf.lua"),
        format!("https_proxy = \"{}\"\n", proxy.url()),
    )
    .unwrap();
    let transport =
        getter_operations::download::UreqRuntimeDownloadTransport::with_data_dir(dir.path());
    drop(transport);
    let agent = getter_http_agent(None);
    if cfg!(feature = "lua") {
        assert_eq!(proxy_of(&agent).map(|p| p.1), Some(proxy.port));
    } else {
        assert_eq!(proxy_of(&agent), None);
    }
}

fn environment_wins_scenario() {
    let conf_proxy = FakeProxy::start();
    let env_proxy = FakeProxy::start();
    let dir = data_dir_with_conf(&format!("http_proxy = \"{}\"\n", conf_proxy.url()));
    record(dir.path());

    std::env::set_var("HTTP_PROXY", env_proxy.url());
    let agent = getter_http_agent(Some(Duration::from_secs(5)));
    assert_eq!(
        get(&agent, "http://env.example.invalid/a").unwrap(),
        "proxy"
    );
    assert_eq!(env_proxy.hits().len(), 1);
    assert!(conf_proxy.hits().is_empty());
    std::env::remove_var("HTTP_PROXY");

    if cfg!(feature = "lua") {
        std::env::set_var("no_proxy", "bypass.example.invalid");
        let agent = getter_http_agent(Some(Duration::from_secs(5)));
        assert_eq!(
            get(&agent, "http://conf.example.invalid/b").unwrap(),
            "proxy"
        );
        assert_eq!(conf_proxy.hits().len(), 1);
        // Bypassed host is contacted directly and fails to resolve.
        assert!(get(&agent, "http://bypass.example.invalid/c").is_err());
        assert_eq!(conf_proxy.hits().len(), 1);
    }
}

fn explicit_proxy_scenario() {
    let conf_proxy = FakeProxy::start();
    let explicit = FakeProxy::start();
    let dir = data_dir_with_conf(&format!("http_proxy = \"{}\"\n", conf_proxy.url()));
    record(dir.path());

    let cfg = HttpProxyConfig {
        http_proxy: Some(explicit.url()),
        https_proxy: None,
        no_proxy: None,
    };
    let agent = getter_http_agent_with_proxy(Some(Duration::from_secs(5)), &cfg).unwrap();
    assert_eq!(
        get(&agent, "http://explicit.example.invalid/x").unwrap(),
        "proxy"
    );
    assert_eq!(explicit.hits().len(), 1);
    assert!(conf_proxy.hits().is_empty());

    // Explicit settings without a proxy keep ureq's default behavior.
    let agent =
        getter_http_agent_with_proxy(Some(Duration::from_secs(5)), &HttpProxyConfig::default())
            .unwrap();
    assert_eq!(proxy_of(&agent), None);
}

fn invalid_proxy_scenario() {
    let dir = data_dir_with_conf("http_proxy = \"http://user:s3cret-pass@not a valid url :::\"\n");
    record(dir.path());
    let agent = getter_http_agent(Some(Duration::from_secs(5)));
    if cfg!(feature = "lua") {
        // Requests fail with a clear error that does not echo the proxy URL,
        // which may carry credentials.
        assert_eq!(proxy_of(&agent), None);
        let err = get(&agent, "http://invalid.example.invalid/x").unwrap_err();
        assert!(
            err.contains(getter_operations::http_agent::INVALID_PROXY_CONFIG_MESSAGE),
            "{err}"
        );
        assert!(!err.contains("s3cret-pass"), "{err}");
    } else {
        assert_eq!(proxy_of(&agent), None);
    }
}

#[cfg(feature = "lua")]
fn provider_setup_scenario() {
    let proxy = FakeProxy::start();
    let dir = data_dir_with_conf(&format!("http_proxy = \"{}\"\n", proxy.url()));
    assert_eq!(proxy_of(&getter_http_agent(None)), None);

    // UpgradeAll dispatches provider.setup.* with its own host, bypassing
    // handle_json_rpc_at.
    let host = getter_operations::provider_setup_host::ProviderSetupHost::new(Some(
        dir.path().to_path_buf(),
    ));
    let _ = getter_operations::provider_setup_rpc::handle_json_rpc_with_host(
        &host,
        r#"{"jsonrpc":"2.0","id":1,"method":"provider.setup.list","params":{}}"#,
    );
    let agent = getter_http_agent(Some(Duration::from_secs(5)));
    assert_eq!(
        get(&agent, "http://setup.example.invalid/x").unwrap(),
        "proxy"
    );
    assert_eq!(proxy.hits().len(), 1);
}

#[test]
fn plain_agent_uses_make_conf_proxy_through_recorded_data_dir() {
    in_child(
        "plain_agent_uses_make_conf_proxy_through_recorded_data_dir",
        plain_agent_scenario,
    );
}

#[test]
fn environment_proxy_wins_over_make_conf_and_no_proxy_bypasses() {
    in_child(
        "environment_proxy_wins_over_make_conf_and_no_proxy_bypasses",
        environment_wins_scenario,
    );
}

#[test]
fn explicit_proxy_settings_are_not_replaced_by_make_conf() {
    in_child(
        "explicit_proxy_settings_are_not_replaced_by_make_conf",
        explicit_proxy_scenario,
    );
}

#[test]
fn invalid_make_conf_proxy_fails_closed() {
    in_child(
        "invalid_make_conf_proxy_fails_closed",
        invalid_proxy_scenario,
    );
}

#[cfg(feature = "lua")]
#[test]
fn provider_setup_with_host_records_the_host_data_dir() {
    in_child(
        "provider_setup_with_host_records_the_host_data_dir",
        provider_setup_scenario,
    );
}

#[test]
fn proxy_credentials_are_redacted_in_errors() {
    use getter_operations::http_agent::{redact_proxy_credentials, ProxyConfigError};
    assert_eq!(
        redact_proxy_credentials("http://user:s3cret-pass@proxy.example:3128"),
        "http://<redacted>@proxy.example:3128"
    );
    assert_eq!(
        redact_proxy_credentials("user:s3cret-pass@proxy.example:3128"),
        "<redacted>@proxy.example:3128"
    );
    assert_eq!(
        redact_proxy_credentials("http://proxy.example:3128"),
        "http://proxy.example:3128"
    );
    let err = getter_http_agent_with_proxy(
        None,
        &HttpProxyConfig {
            http_proxy: Some("http://user:s3cret-pass@bad proxy::".to_owned()),
            https_proxy: None,
            no_proxy: None,
        },
    )
    .unwrap_err();
    assert!(matches!(err, ProxyConfigError::InvalidProxyUrl { .. }));
    let message = err.to_string();
    assert!(!message.contains("s3cret-pass"), "{message}");
    assert!(message.contains("<redacted>"), "{message}");
}

#[cfg(feature = "lua")]
#[test]
fn github_release_transport_with_data_dir_honors_make_conf_invalid_proxy_without_prior_startup() {
    let dir = tempfile::tempdir().unwrap();
    let conf_dir = dir.path().join("etc/portage");
    std::fs::create_dir_all(&conf_dir).unwrap();
    std::fs::write(
        conf_dir.join("make.conf.lua"),
        "https_proxy = \"not a valid proxy url://\"\n",
    )
    .unwrap();
    let transport = getter_operations::github_releases::UreqGithubReleaseTransport::with_data_dir(
        dir.path(),
    );
    let db = getter_storage::CacheDb::open_in_memory().unwrap();
    let error = getter_operations::github_releases::read_or_refresh_github_releases_from_transport(
        &db,
        getter_operations::github_releases::GithubReleaseConfig {
            api_base_url: "http://127.0.0.1:1".to_owned(),
            owner: "CeuiLiSA".to_owned(),
            repo: "Pixiv-Clover".to_owned(),
        },
        getter_operations::provider_cache::ProviderCacheMode::ForceRefresh,
        &transport,
    )
    .unwrap_err();
    assert!(
        error
            .to_string()
            .contains(getter_operations::http_agent::INVALID_PROXY_CONFIG_MESSAGE),
        "expected invalid proxy error, got: {error}"
    );
}
