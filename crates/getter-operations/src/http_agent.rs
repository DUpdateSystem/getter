//! Shared HTTPS agent construction for getter-owned network operations.
//!
//! Every ureq agent used by getter operations must go through
//! [`getter_http_agent`] (or [`getter_http_agent_with_proxy`] /
//! [`getter_http_agent_for_data_dir`]) so that the TLS trust configuration stays
//! identical across downloads, provider API calls and catalog imports. When the
//! `rustls-platform-verifier` feature is enabled (Android embedders), the
//! platform certificate verifier is used instead of the bundled webpki roots.
//! This mirrors the legacy getter master fix that reused the platform TLS
//! configuration for HTTPS downloads.

use crate::config::{load_runtime_effective_config, ConfigError, EffectiveConfig};
use std::path::Path;
use std::time::Duration;

/// Proxy configuration resolved from `make.conf.lua` / `package.env` / environment.
///
/// Process environment variables take precedence over config files (handled by
/// [`EffectiveConfig`] for `http_proxy` / `https_proxy`, and checked here for
/// `NO_PROXY` / `no_proxy`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpProxyConfig {
    pub http_proxy: Option<String>,
    pub https_proxy: Option<String>,
    pub no_proxy: Option<String>,
}

/// Errors produced when loading or parsing proxy settings for HTTP clients.
#[derive(Debug, thiserror::Error)]
pub enum ProxyConfigError {
    #[error("failed to load configuration for HTTP proxy: {0}")]
    Config(#[from] ConfigError),
    #[error("invalid proxy URL '{}': {reason}", redact_proxy_credentials(url))]
    InvalidProxyUrl { url: String, reason: String },
}

impl HttpProxyConfig {
    /// Extracts proxy settings from an [`EffectiveConfig`] and falls back to
    /// `NO_PROXY` / `no_proxy` from the process environment for bypass rules.
    pub fn from_effective_config(cfg: &EffectiveConfig) -> Self {
        Self {
            http_proxy: cfg.http_proxy.clone(),
            https_proxy: cfg.https_proxy.clone(),
            no_proxy: env_no_proxy(),
        }
    }

    /// Reads proxy settings directly from standard environment variables.
    pub fn from_env() -> Self {
        Self {
            http_proxy: first_non_empty_env(&["HTTP_PROXY", "http_proxy"]),
            https_proxy: first_non_empty_env(&["HTTPS_PROXY", "https_proxy"]),
            no_proxy: env_no_proxy(),
        }
    }

    /// Selects the highest-precedence proxy string for a single `ureq::Agent`.
    ///
    /// Matches `ureq::Proxy::try_from_env` ordering: `https_proxy` takes
    /// precedence over `http_proxy` when both are set.
    pub fn selected_proxy_url(&self) -> Option<&str> {
        self.https_proxy
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| self.http_proxy.as_deref().filter(|s| !s.trim().is_empty()))
    }

    /// Builds a [`ureq::Proxy`] if `http_proxy` or `https_proxy` is configured,
    /// applying any `no_proxy` bypass rules cleanly.
    pub fn build_ureq_proxy(&self) -> Result<Option<ureq::Proxy>, ProxyConfigError> {
        let Some(raw) = self.selected_proxy_url() else {
            return Ok(None);
        };
        let raw = raw.trim();
        let parsed = ureq::Proxy::new(raw).map_err(|err| ProxyConfigError::InvalidProxyUrl {
            url: raw.to_owned(),
            reason: err.to_string(),
        })?;
        let Some(no_proxy) = self.no_proxy.as_deref().filter(|s| !s.trim().is_empty()) else {
            return Ok(Some(parsed));
        };
        let mut builder = ureq::Proxy::builder(parsed.protocol())
            .host(parsed.host())
            .port(parsed.port())
            .resolve_target(parsed.resolve_target());
        if let Some(username) = parsed.username() {
            builder = builder.username(username);
        }
        if let Some(password) = parsed.password() {
            builder = builder.password(password);
        }
        for entry in no_proxy.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            builder = builder.no_proxy(entry);
        }
        let proxy = builder
            .build()
            .map_err(|err| ProxyConfigError::InvalidProxyUrl {
                url: raw.to_owned(),
                reason: err.to_string(),
            })?;
        Ok(Some(proxy))
    }
}

/// Message returned by every request of an agent whose configured proxy URL is
/// invalid. It never includes the proxy URL, which may carry credentials.
pub const INVALID_PROXY_CONFIG_MESSAGE: &str =
    "invalid proxy configuration: http_proxy/https_proxy is not a valid proxy URL";

#[derive(Debug)]
struct InvalidProxyConfig;

impl std::fmt::Display for InvalidProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(INVALID_PROXY_CONFIG_MESSAGE)
    }
}

impl std::error::Error for InvalidProxyConfig {}

/// Fails every request with [`INVALID_PROXY_CONFIG_MESSAGE`] before connecting.
struct InvalidProxyMiddleware;

impl ureq::middleware::Middleware for InvalidProxyMiddleware {
    fn handle(
        &self,
        _request: ureq::http::Request<ureq::SendBody<'_>>,
        _next: ureq::middleware::MiddlewareNext,
    ) -> Result<ureq::http::Response<ureq::Body>, ureq::Error> {
        Err(ureq::Error::Other(Box::new(InvalidProxyConfig)))
    }
}

/// Returns `url` with any `user:password@` credentials replaced by `<redacted>`.
pub fn redact_proxy_credentials(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return redact_userinfo_without_scheme(url);
    };
    let rest = &url[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    match authority.rfind('@') {
        Some(at) => format!("{}<redacted>@{}", &url[..scheme_end + 3], &rest[at + 1..]),
        None => url.to_owned(),
    }
}

fn redact_userinfo_without_scheme(url: &str) -> String {
    let authority_end = url.find(['/', '?', '#']).unwrap_or(url.len());
    match url[..authority_end].rfind('@') {
        Some(at) => format!("<redacted>@{}", &url[at + 1..]),
        None => url.to_owned(),
    }
}

/// Build a ureq agent with the getter TLS policy and the given global timeout.
///
/// Also applies the `http_proxy` / `https_proxy` settings of the data dir
/// recorded by [`crate::tls_policy::set_config_data_dir`] (the same mechanism
/// the TLS settings use), so every getter HTTP client honors `make.conf.lua`.
pub fn getter_http_agent(timeout: Option<Duration>) -> ureq::Agent {
    let mut builder = ureq::Agent::config_builder().timeout_global(timeout);
    match recorded_config_proxy() {
        RecordedProxy::Default => {}
        RecordedProxy::Proxy(proxy) => builder = builder.proxy(Some(proxy)),
        RecordedProxy::Invalid => builder = builder.middleware(InvalidProxyMiddleware),
    }
    let builder = builder
        .tls_config(crate::tls_policy::apply_to_ureq(ureq::tls::TlsConfig::builder()).build());
    crate::tls_policy::ureq_agent_with_policy_connector(builder.build())
}

/// Build a ureq agent with the getter TLS policy, timeout, and explicit proxy settings.
///
/// When neither `http_proxy` nor `https_proxy` is set in `proxy_config`, the
/// default `ureq` behavior is preserved.
pub fn getter_http_agent_with_proxy(
    timeout: Option<Duration>,
    proxy_config: &HttpProxyConfig,
) -> Result<ureq::Agent, ProxyConfigError> {
    let mut builder = ureq::Agent::config_builder().timeout_global(timeout);
    if let Some(proxy) = proxy_config.build_ureq_proxy()? {
        builder = builder.proxy(Some(proxy));
    }
    let builder = builder
        .tls_config(crate::tls_policy::apply_to_ureq(ureq::tls::TlsConfig::builder()).build());
    Ok(crate::tls_policy::ureq_agent_with_policy_connector(
        builder.build(),
    ))
}

/// Build a ureq agent configured with the effective proxy settings for `data_dir`.
///
/// Returns an error if Lua/text-state config loading fails or a configured proxy
/// URL is invalid.
pub fn getter_http_agent_for_data_dir(
    data_dir: &Path,
    timeout: Option<Duration>,
) -> Result<ureq::Agent, ProxyConfigError> {
    let cfg = load_runtime_effective_config(data_dir)?;
    // Records the data dir and applies the TLS settings. An invalid extra CA
    // configuration is not an error here: HTTPS connections fail closed with
    // the explanatory message, and startup reports it as a diagnostic.
    crate::tls_policy::set_config_data_dir(data_dir);
    let proxy_config = HttpProxyConfig::from_effective_config(&cfg);
    getter_http_agent_with_proxy(timeout, &proxy_config)
}

/// Environment variables `ureq` reads for its default proxy, in its order.
const ENV_PROXY_VARIABLES: &[&str] = &[
    "ALL_PROXY",
    "all_proxy",
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
];

/// Whether `ureq`'s default proxy (read from the process environment) is set.
///
/// Mirrors `ureq::Proxy::try_from_env`: the first non-empty, parseable
/// variable wins.
fn env_proxy_configured() -> bool {
    ENV_PROXY_VARIABLES.iter().any(|name| {
        std::env::var(name)
            .ok()
            .map(|value| value.trim().to_owned())
            .filter(|value| !value.is_empty())
            .is_some_and(|value| ureq::Proxy::new(&value).is_ok())
    })
}

/// Resolves the proxy for agents built without explicit proxy settings.
///
/// - A proxy from the process environment keeps `ureq`'s default behavior
///   (the builder default already is that proxy), so environment wins.
/// - Otherwise `http_proxy` / `https_proxy` from the recorded data dir's
///   effective configuration apply, with `NO_PROXY` / `no_proxy` bypass rules.
/// - With no proxy configured anywhere, the agent is left unchanged.
/// - An invalid configured proxy URL fails closed: requests go to an unusable
///   loopback proxy instead of silently bypassing the configured proxy.
enum RecordedProxy {
    /// Keep ureq's default proxy handling.
    Default,
    Proxy(ureq::Proxy),
    /// The configured proxy URL is invalid: fail every request with a clear
    /// error instead of connecting directly or through a dummy proxy.
    Invalid,
}

fn recorded_config_proxy() -> RecordedProxy {
    if env_proxy_configured() {
        return RecordedProxy::Default;
    }
    let Some(data_dir) = crate::tls_policy::recorded_config_data_dir() else {
        return RecordedProxy::Default;
    };
    let Ok(cfg) = load_runtime_effective_config(&data_dir) else {
        return RecordedProxy::Default;
    };
    let proxy_config = HttpProxyConfig::from_effective_config(&cfg);
    if proxy_config.selected_proxy_url().is_none() {
        return RecordedProxy::Default;
    }
    match proxy_config.build_ureq_proxy() {
        Ok(Some(proxy)) => RecordedProxy::Proxy(proxy),
        Ok(None) => RecordedProxy::Default,
        Err(_) => RecordedProxy::Invalid,
    }
}

/// Proxy choice for HTTP stacks other than ureq (the gix/reqwest Git transport).
pub(crate) enum ConfiguredProxy {
    /// Keep the stack's default proxy handling (environment proxy, or none).
    Default,
    /// Use this proxy URL, with the `NO_PROXY` / `no_proxy` bypass list.
    Proxy {
        url: String,
        no_proxy: Option<String>,
    },
    /// The configured proxy URL is invalid.
    Invalid,
}

/// Resolves the `make.conf.lua` proxy with the same precedence as
/// [`getter_http_agent`]: an environment proxy wins, otherwise the recorded
/// data dir's `https_proxy` / `http_proxy` apply.
pub(crate) fn configured_proxy_for_other_clients() -> ConfiguredProxy {
    if env_proxy_configured() {
        return ConfiguredProxy::Default;
    }
    let Some(data_dir) = crate::tls_policy::recorded_config_data_dir() else {
        return ConfiguredProxy::Default;
    };
    let Ok(cfg) = load_runtime_effective_config(&data_dir) else {
        return ConfiguredProxy::Default;
    };
    let proxy_config = HttpProxyConfig::from_effective_config(&cfg);
    let Some(url) = proxy_config.selected_proxy_url() else {
        return ConfiguredProxy::Default;
    };
    match proxy_config.build_ureq_proxy() {
        Ok(Some(_)) => ConfiguredProxy::Proxy {
            url: url.trim().to_owned(),
            no_proxy: proxy_config.no_proxy.clone(),
        },
        Ok(None) => ConfiguredProxy::Default,
        Err(_) => ConfiguredProxy::Invalid,
    }
}

/// Proxy environment variables for `git` subprocesses (`sync-type = git`).
///
/// `git` reads `http_proxy` / `https_proxy` / `all_proxy` (and `no_proxy`)
/// from its environment, so a proxy configured only in `make.conf.lua` never
/// reached it. Returns the variables to add to the child environment: empty
/// when the process environment already configures a proxy for `git` (the
/// environment wins, as for HTTP clients), when no data dir is recorded, or
/// when no proxy is configured.
pub(crate) fn git_proxy_env() -> Vec<(&'static str, String)> {
    const GIT_ENV_PROXY_VARIABLES: &[&str] = &[
        "all_proxy",
        "ALL_PROXY",
        "https_proxy",
        "HTTPS_PROXY",
        "http_proxy",
    ];
    let env_set = GIT_ENV_PROXY_VARIABLES.iter().any(|name| {
        std::env::var(name)
            .map(|value| !value.trim().is_empty())
            .unwrap_or(false)
    });
    if env_set {
        return Vec::new();
    }
    let Some(data_dir) = crate::tls_policy::recorded_config_data_dir() else {
        return Vec::new();
    };
    let Ok(cfg) = load_runtime_effective_config(&data_dir) else {
        return Vec::new();
    };
    let mut vars = Vec::new();
    if let Some(proxy) = cfg.http_proxy {
        vars.push(("http_proxy", proxy));
    }
    if let Some(proxy) = cfg.https_proxy {
        vars.push(("https_proxy", proxy));
    }
    vars
}

fn env_no_proxy() -> Option<String> {
    first_non_empty_env(&["NO_PROXY", "no_proxy"])
}

fn first_non_empty_env(names: &[&str]) -> Option<String> {
    for name in names {
        if let Ok(value) = std::env::var(name) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_owned());
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_agent_with_and_without_timeout() {
        let _ = getter_http_agent(None);
        let _ = getter_http_agent(Some(Duration::from_secs(5)));
    }

    #[test]
    fn proxy_config_prefers_https_and_applies_no_proxy() {
        let cfg = HttpProxyConfig {
            http_proxy: Some("http://proxy-http.example:8080".into()),
            https_proxy: Some("http://proxy-https.example:8443".into()),
            no_proxy: Some("localhost, .internal.example".into()),
        };
        assert_eq!(
            cfg.selected_proxy_url(),
            Some("http://proxy-https.example:8443")
        );
        let proxy = cfg.build_ureq_proxy().unwrap().expect("proxy built");
        assert_eq!(proxy.host(), "proxy-https.example");
        assert_eq!(proxy.port(), 8443);
        let bypassed: ureq::http::Uri = "https://api.internal.example/v1".parse().unwrap();
        let proxied: ureq::http::Uri = "https://example.org/file.apk".parse().unwrap();
        assert!(proxy.is_no_proxy(&bypassed));
        assert!(!proxy.is_no_proxy(&proxied));
        let _agent = getter_http_agent_with_proxy(Some(Duration::from_secs(5)), &cfg).unwrap();
    }

    #[test]
    fn proxy_config_falls_back_to_http_proxy_and_rejects_invalid_url() {
        let http_only = HttpProxyConfig {
            http_proxy: Some("http://127.0.0.1:3128".into()),
            https_proxy: None,
            no_proxy: None,
        };
        let proxy = http_only.build_ureq_proxy().unwrap().expect("proxy built");
        assert_eq!(proxy.host(), "127.0.0.1");
        assert_eq!(proxy.port(), 3128);

        let unset = HttpProxyConfig::default();
        assert!(unset.build_ureq_proxy().unwrap().is_none());
        let _agent = getter_http_agent_with_proxy(None, &unset).unwrap();

        let invalid = HttpProxyConfig {
            http_proxy: Some("not a valid url :::".into()),
            https_proxy: None,
            no_proxy: None,
        };
        assert!(matches!(
            invalid.build_ureq_proxy(),
            Err(ProxyConfigError::InvalidProxyUrl { .. })
        ));
    }

    #[test]
    fn builds_agent_for_data_dir_with_default_config() {
        let temp = tempfile::tempdir().unwrap();
        let _agent =
            getter_http_agent_for_data_dir(temp.path(), Some(Duration::from_secs(3))).unwrap();
    }
}

#[cfg(test)]
mod git_proxy_env_tests {
    use super::*;

    const CHILD_ENV: &str = "GETTER_GIT_PROXY_ENV_TEST_CHILD";

    /// Runs in a child process so the recorded data dir and proxy environment
    /// variables stay isolated from other unit tests.
    #[test]
    fn git_subprocesses_receive_make_conf_proxy_unless_env_sets_one() {
        if std::env::var(CHILD_ENV).is_ok() {
            for name in [
                "all_proxy",
                "ALL_PROXY",
                "https_proxy",
                "HTTPS_PROXY",
                "http_proxy",
            ] {
                std::env::remove_var(name);
            }
            let tmp = tempfile::tempdir().unwrap();
            std::fs::create_dir_all(tmp.path().join("etc/portage")).unwrap();
            std::fs::write(
                tmp.path().join("etc/portage/make.conf.lua"),
                "http_proxy = \"http://git-conf.example:3128\"\nhttps_proxy = \"http://git-confs.example:3129\"\n",
            )
            .unwrap();
            crate::tls_policy::reset_config_data_dir_for_tests();
            assert!(git_proxy_env().is_empty(), "no data dir recorded");
            crate::tls_policy::set_config_data_dir(tmp.path());
            if cfg!(feature = "lua") {
                assert_eq!(
                    git_proxy_env(),
                    vec![
                        ("http_proxy", "http://git-conf.example:3128".to_owned()),
                        ("https_proxy", "http://git-confs.example:3129".to_owned()),
                    ]
                );
            } else {
                assert!(git_proxy_env().is_empty(), "make.conf.lua needs lua");
            }
            std::env::set_var("https_proxy", "http://git-env.example:3128");
            assert!(git_proxy_env().is_empty(), "environment proxy wins");
            return;
        }
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "http_agent::git_proxy_env_tests::git_subprocesses_receive_make_conf_proxy_unless_env_sets_one",
                "--exact",
            ])
            .env(CHILD_ENV, "1")
            .output()
            .unwrap();
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("running 1 test"),
            "child scenario did not run"
        );
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
