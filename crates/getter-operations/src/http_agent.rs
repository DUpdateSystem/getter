//! Shared HTTPS agent construction for getter-owned network operations.
//!
//! Every ureq agent used by getter operations must go through
//! [`getter_http_agent`] so that the TLS trust configuration stays identical
//! across downloads, provider API calls and catalog imports. When the
//! `rustls-platform-verifier` feature is enabled (Android embedders), the
//! platform certificate verifier is used instead of the bundled webpki roots.
//! This mirrors the legacy getter master fix that reused the platform TLS
//! configuration for HTTPS downloads.

use std::time::Duration;

/// Build a ureq agent with the getter TLS policy and the given global timeout.
pub fn getter_http_agent(timeout: Option<Duration>) -> ureq::Agent {
    let builder = ureq::Agent::config_builder().timeout_global(timeout);
    #[cfg(feature = "rustls-platform-verifier")]
    let builder = builder.tls_config(
        ureq::tls::TlsConfig::builder()
            .root_certs(ureq::tls::RootCerts::PlatformVerifier)
            .build(),
    );
    builder.build().new_agent()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_agent_with_and_without_timeout() {
        let _ = getter_http_agent(None);
        let _ = getter_http_agent(Some(Duration::from_secs(5)));
    }
}
