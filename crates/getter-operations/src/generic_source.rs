//! Evaluator for declarative generic sources (`metadata.jsonc` `"source": { ... }`)
//! usable without writing Lua scripts.
//!
//! Supports:
//! - `regex`: regex extraction on an HTTP page body
//! - `http_header`: HTTP header extraction (HEAD without redirects by default)
//! - `html`: CSS selector (`scraper`) or XPath (`sxd-xpath` + `sxd-document`)
//! - `jq`: JSON query via `jaq-core` / `jaq-std` / `jaq-json`
//! - `command`: local command execution guarded by an explicit per-command,
//!   non-remotely-grantable user grant (`command:<sha256_prefix>`), no shell by
//!   default, bounded timeout, and bounded stdout output cap.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use getter_core::generic_source::{
    command_permission_id, GenericSourceSpec, HttpSourceRequest, VersionFilterOptions,
};
use getter_core::repository::PackageDirectoryMetadata;
use getter_core::update::compare_versions;
use getter_core::{
    PackageId, PackagePermissions, RepositoryId, ResolvedPackage, UpdateArtifact, UpdateCandidate,
};
use regex::Regex;

use crate::permissions::{self, PermissionError};
use crate::provider_secrets;

pub const DEFAULT_COMMAND_TIMEOUT_SECS: u64 = 15;
pub const MAX_COMMAND_TIMEOUT_SECS: u64 = 120;
pub const DEFAULT_COMMAND_MAX_OUTPUT_BYTES: usize = 64 * 1024;
pub const MAX_COMMAND_OUTPUT_BYTES: usize = 1024 * 1024;
pub const DEFAULT_VERSION_LIMIT: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedHttpRequest {
    pub url: String,
    pub method: String,
    pub headers: BTreeMap<String, String>,
    /// Secret-derived headers kept separate from plain headers so they are
    /// dropped permanently if any redirect changes scheme, host, or port.
    pub secret_headers: BTreeMap<String, String>,
    pub post_data: Option<String>,
    pub post_data_type: Option<String>,
    pub follow_redirects: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GenericSourceHttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub trait GenericSourceHttpTransport {
    fn send(
        &self,
        request: &ResolvedHttpRequest,
    ) -> Result<GenericSourceHttpResponse, GenericSourceError>;
}

#[derive(Debug, thiserror::Error)]
pub enum GenericSourceError {
    #[error("permission error: {0}")]
    Permission(#[from] PermissionError),
    #[error("command execution requires a data directory for explicit per-command grants")]
    CommandRequiresDataDir,
    #[error("command rejected: {detail}")]
    CommandRejected { detail: String },
    #[error("command timed out after {timeout_secs}s")]
    CommandTimeout { timeout_secs: u64 },
    #[error("command stdout exceeded limit of {limit_bytes} bytes")]
    CommandOutputLimit { limit_bytes: usize },
    #[error("failed to spawn command '{program}': {source}")]
    CommandSpawn {
        program: String,
        #[source]
        source: std::io::Error,
    },
    #[error("command '{program}' exited with status {status:?}: {stderr}")]
    CommandFailed {
        program: String,
        status: Option<i32>,
        stderr: String,
    },
    #[error("secret '{secret_ref}' is not configured for header '{header}'")]
    MissingSecret { header: String, secret_ref: String },
    #[error("secret '{secret_ref}' for header '{header}' must be host-scoped (<provider>.host.<h_host>.<field>)")]
    SecretNotHostScoped { header: String, secret_ref: String },
    #[error("host-scoped secret '{secret_ref}' does not match request URL '{url}'")]
    SecretHostMismatch { secret_ref: String, url: String },
    #[error("invalid HTTP header '{name}': contains control characters")]
    InvalidHeader { name: String },
    #[error("HTTP request failed for '{url}': {detail}")]
    Http { url: String, detail: String },
    #[error("HTTP status {status} for '{url}'")]
    HttpStatus { url: String, status: u16 },
    #[error("invalid regex '{pattern}': {source}")]
    InvalidRegex {
        pattern: String,
        #[source]
        source: regex::Error,
    },
    #[error("invalid HTML source configuration: {0}")]
    InvalidHtmlConfig(String),
    #[error("invalid CSS selector '{selector}': {detail}")]
    InvalidCssSelector { selector: String, detail: String },
    #[error("XPath error: {0}")]
    XPath(String),
    #[error("jq error: {0}")]
    Jq(String),
    #[error("invalid UTF-8 response body: {0}")]
    Utf8(#[from] std::string::FromUtf8Error),
}

/// Live HTTP transport backed by `ureq`.
pub struct UreqGenericSourceHttpTransport {
    timeout: Duration,
    data_dir: Option<std::path::PathBuf>,
}

impl Default for UreqGenericSourceHttpTransport {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            data_dir: None,
        }
    }
}

impl UreqGenericSourceHttpTransport {
    pub fn with_data_dir(data_dir: impl Into<std::path::PathBuf>) -> Self {
        Self {
            timeout: Duration::from_secs(30),
            data_dir: Some(data_dir.into()),
        }
    }
}

pub(crate) fn require_generic_network(
    data_dir: Option<&Path>,
    url: &str,
) -> Result<(), GenericSourceError> {
    let Some(data_dir) = data_dir else {
        return Err(GenericSourceError::Http {
            url: url.to_owned(),
            detail: "network permission check requires a data directory".to_owned(),
        });
    };
    let Some(host) = crate::download::http_url_host(url) else {
        return Err(GenericSourceError::Http {
            url: url.to_owned(),
            detail: "URL has no valid HTTP(S) host".to_owned(),
        });
    };
    if permissions::require_ids(data_dir, &["allow_free_network".to_owned()]).is_ok() {
        return Ok(());
    }
    permissions::require_ids(data_dir, &[format!("network:host:{host}")])?;
    Ok(())
}

fn parse_http_origin(url: &str) -> Option<provider_secrets::HttpOrigin> {
    provider_secrets::HttpOrigin::parse(url)
}

fn is_redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
}

impl GenericSourceHttpTransport for UreqGenericSourceHttpTransport {
    fn send(
        &self,
        request: &ResolvedHttpRequest,
    ) -> Result<GenericSourceHttpResponse, GenericSourceError> {
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(self.timeout))
            .max_redirects(0)
            .http_status_as_error(false)
            .build()
            .new_agent();

        let initial_origin = parse_http_origin(&request.url);
        let mut current_url = request.url.clone();
        let mut current_method = request.method.to_ascii_uppercase();
        let mut secrets_allowed = true;
        let mut redirects = 0usize;
        const MAX_REDIRECTS: usize = 10;

        loop {
            let current_origin = parse_http_origin(&current_url);
            let drop_sensitive_plain =
                !secrets_allowed || initial_origin.is_none() || current_origin != initial_origin;
            let send_secrets = secrets_allowed
                && !request.secret_headers.is_empty()
                && initial_origin.is_some()
                && current_origin == initial_origin;

            let response = match current_method.as_str() {
                "GET" => {
                    let mut req = agent.get(&current_url);
                    for (k, v) in &request.headers {
                        if drop_sensitive_plain && is_sensitive_header(k) {
                            continue;
                        }
                        req = req.header(k.as_str(), v.as_str());
                    }
                    if send_secrets {
                        for (k, v) in &request.secret_headers {
                            req = req.header(k.as_str(), v.as_str());
                        }
                    }
                    req.call()
                }
                "HEAD" => {
                    let mut req = agent.head(&current_url);
                    for (k, v) in &request.headers {
                        if drop_sensitive_plain && is_sensitive_header(k) {
                            continue;
                        }
                        req = req.header(k.as_str(), v.as_str());
                    }
                    if send_secrets {
                        for (k, v) in &request.secret_headers {
                            req = req.header(k.as_str(), v.as_str());
                        }
                    }
                    req.call()
                }
                "POST" => {
                    let mut req = agent.post(&current_url);
                    for (k, v) in &request.headers {
                        if drop_sensitive_plain && is_sensitive_header(k) {
                            continue;
                        }
                        req = req.header(k.as_str(), v.as_str());
                    }
                    if send_secrets {
                        for (k, v) in &request.secret_headers {
                            req = req.header(k.as_str(), v.as_str());
                        }
                    }
                    if let Some(content_type) = &request.post_data_type {
                        req = req.header("Content-Type", content_type.as_str());
                    }
                    let body = request.post_data.as_deref().unwrap_or("");
                    req.send(body)
                }
                other => {
                    return Err(GenericSourceError::Http {
                        url: current_url,
                        detail: format!("unsupported HTTP method '{other}'"),
                    });
                }
            }
            .map_err(|err| GenericSourceError::Http {
                url: current_url.clone(),
                detail: err.to_string(),
            })?;

            let status = response.status().as_u16();
            if request.follow_redirects && is_redirect_status(status) {
                let location = response
                    .headers()
                    .get("location")
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
                    .ok_or_else(|| GenericSourceError::Http {
                        url: current_url.clone(),
                        detail: format!("redirect (HTTP {status}) missing Location header"),
                    })?;
                let next_url = provider_secrets::resolve_redirect_target(&current_url, &location)
                    .ok_or_else(|| GenericSourceError::Http {
                    url: current_url.clone(),
                    detail: format!("invalid redirect target '{location}'"),
                })?;
                redirects += 1;
                if redirects > MAX_REDIRECTS {
                    return Err(GenericSourceError::Http {
                        url: current_url,
                        detail: format!("exceeded {MAX_REDIRECTS} redirects"),
                    });
                }
                if parse_http_origin(&next_url) != initial_origin {
                    secrets_allowed = false;
                }
                require_generic_network(self.data_dir.as_deref(), &next_url)?;
                if status == 303 && current_method == "POST" {
                    current_method = "GET".to_owned();
                }
                current_url = next_url;
                continue;
            }

            let headers = response
                .headers()
                .iter()
                .map(|(k, v)| {
                    (
                        k.as_str().to_owned(),
                        v.to_str().unwrap_or_default().to_owned(),
                    )
                })
                .collect::<Vec<_>>();
            let body = if current_method == "HEAD" {
                Vec::new()
            } else {
                response
                    .into_body()
                    .read_to_vec()
                    .map_err(|err| GenericSourceError::Http {
                        url: current_url.clone(),
                        detail: err.to_string(),
                    })?
            };
            return Ok(GenericSourceHttpResponse {
                status,
                headers,
                body,
            });
        }
    }
}

/// Resolves plain and secret-backed HTTP headers for a declarative source.
pub fn resolve_http_request(
    data_dir: Option<&Path>,
    request: &HttpSourceRequest,
    default_method: &str,
    default_follow_redirects: bool,
) -> Result<ResolvedHttpRequest, GenericSourceError> {
    let mut headers = BTreeMap::new();
    for (name, value) in &request.headers {
        validate_header(name, value)?;
        headers.insert(name.clone(), value.clone());
    }
    let mut secret_headers = BTreeMap::new();
    for (name, spec) in &request.secret_headers {
        let Some((_provider, expected_segment, _field)) =
            provider_secrets::parse_host_scoped_secret_ref(&spec.secret_ref)
        else {
            return Err(GenericSourceError::SecretNotHostScoped {
                header: name.clone(),
                secret_ref: spec.secret_ref.clone(),
            });
        };
        if !provider_secrets::host_matches_secret_segment(&request.url, expected_segment) {
            return Err(GenericSourceError::SecretHostMismatch {
                secret_ref: spec.secret_ref.clone(),
                url: request.url.clone(),
            });
        }
        let secret_val =
            provider_secrets::lookup_secret(data_dir, &spec.secret_ref).ok_or_else(|| {
                GenericSourceError::MissingSecret {
                    header: name.clone(),
                    secret_ref: spec.secret_ref.clone(),
                }
            })?;
        let combined = match &spec.prefix {
            Some(prefix) => format!("{prefix}{secret_val}"),
            None => secret_val,
        };
        validate_header(name, &combined)?;
        secret_headers.insert(name.clone(), combined);
    }

    let method = request
        .method
        .as_deref()
        .unwrap_or(default_method)
        .to_ascii_uppercase();
    let follow_redirects = request.follow_redirects.unwrap_or(default_follow_redirects);

    Ok(ResolvedHttpRequest {
        url: request.url.clone(),
        method,
        headers,
        secret_headers,
        post_data: request.post_data.clone(),
        post_data_type: request.post_data_type.clone(),
        follow_redirects,
    })
}

fn validate_header(name: &str, value: &str) -> Result<(), GenericSourceError> {
    let bad = |b: u8| b == b'\r' || b == b'\n' || b == 0;
    if name.is_empty() || name.bytes().any(bad) || value.bytes().any(bad) {
        return Err(GenericSourceError::InvalidHeader {
            name: name.to_owned(),
        });
    }
    Ok(())
}

/// Evaluates a declarative `GenericSourceSpec` into a `ResolvedPackage`.
pub fn evaluate_generic_source(
    data_dir: Option<&Path>,
    repository_id: &RepositoryId,
    package_id: &PackageId,
    metadata: &PackageDirectoryMetadata,
    spec: &GenericSourceSpec,
    transport: &dyn GenericSourceHttpTransport,
) -> Result<ResolvedPackage, GenericSourceError> {
    let source_url = match spec {
        GenericSourceSpec::Regex { request, .. }
        | GenericSourceSpec::HttpHeader { request, .. }
        | GenericSourceSpec::Html { request, .. }
        | GenericSourceSpec::Jq { request, .. } => Some(request.url.as_str()),
        GenericSourceSpec::Command { .. } => None,
    };
    if let Some(url) = source_url {
        require_generic_network(data_dir, url)?;
    }

    let (raw_versions, filter_opts) = match spec {
        GenericSourceSpec::Regex {
            request,
            regex,
            filter,
        } => {
            let resolved = resolve_http_request(data_dir, request, "GET", true)?;
            let resp = transport.send(&resolved)?;
            ensure_ok_status(&resolved.url, resp.status)?;
            let text = String::from_utf8(resp.body)?;
            (extract_regex_matches(&text, regex)?, filter)
        }
        GenericSourceSpec::HttpHeader {
            request,
            header,
            regex,
            filter,
        } => {
            let resolved = resolve_http_request(data_dir, request, "HEAD", false)?;
            let resp = transport.send(&resolved)?;
            if resp.status >= 400 {
                return Err(GenericSourceError::HttpStatus {
                    url: resolved.url,
                    status: resp.status,
                });
            }
            let target_header = header.as_deref().unwrap_or("location").to_ascii_lowercase();
            let mut values = Vec::new();
            for (k, v) in &resp.headers {
                if k.to_ascii_lowercase() == target_header {
                    if let Some(pat) = regex {
                        values.extend(extract_regex_matches(v, pat)?);
                    } else if !v.trim().is_empty() {
                        values.push(v.trim().to_owned());
                    }
                }
            }
            (values, filter)
        }
        GenericSourceSpec::Html {
            request,
            css,
            xpath,
            is_xml,
            attribute,
            regex,
            filter,
        } => {
            let resolved = resolve_http_request(data_dir, request, "GET", true)?;
            let resp = transport.send(&resolved)?;
            ensure_ok_status(&resolved.url, resp.status)?;
            let text = String::from_utf8(resp.body)?;
            let extracted = evaluate_html_or_xml(
                &text,
                css.as_deref(),
                xpath.as_deref(),
                *is_xml,
                attribute.as_deref(),
            )?;
            let values = if let Some(pat) = regex {
                let mut out = Vec::new();
                for item in extracted {
                    out.extend(extract_regex_matches(&item, pat)?);
                }
                out
            } else {
                extracted
            };
            (values, filter)
        }
        GenericSourceSpec::Jq {
            request,
            filter,
            version_filter,
        } => {
            let resolved = resolve_http_request(data_dir, request, "GET", true)?;
            let resp = transport.send(&resolved)?;
            ensure_ok_status(&resolved.url, resp.status)?;
            let values = evaluate_jq(&resp.body, filter)?;
            (values, version_filter)
        }
        GenericSourceSpec::Command {
            program,
            args,
            use_shell,
            timeout_secs,
            max_output_bytes,
            working_dir,
            regex,
            version_filter,
        } => {
            let stdout = execute_guarded_command(
                data_dir,
                program,
                args,
                *use_shell,
                *timeout_secs,
                *max_output_bytes,
                working_dir.as_deref(),
            )?;
            let values = if let Some(pat) = regex {
                extract_regex_matches(&stdout, pat)?
            } else {
                stdout
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            };
            (values, version_filter)
        }
    };

    let versions = filter_and_sort_versions(raw_versions, filter_opts)?;
    let source_name = spec.source_name().to_owned();
    let updates = versions
        .into_iter()
        .map(|version| {
            let artifacts = match &filter_opts.artifact_url_template {
                Some(template) => {
                    let url = template.replace("{version}", &version);
                    let file_name = url
                        .rsplit('/')
                        .next()
                        .filter(|s| !s.is_empty())
                        .map(ToOwned::to_owned);
                    vec![UpdateArtifact {
                        name: format!("{package_id}-{version}"),
                        url,
                        content_type: None,
                        file_name,
                        sha256: None,
                        checksum_url: None,
                        size: None,
                        manual_only: false,
                    }]
                }
                None => Vec::new(),
            };
            UpdateCandidate {
                version,
                version_code: None,
                changelog: None,
                channel: None,
                source: Some(source_name.clone()),
                artifacts,
                install: None,
                depends: Vec::new(),
            }
        })
        .collect();

    let installed = {
        #[cfg(feature = "lua")]
        {
            vec![getter_core::lua::metadata_installed_target(metadata)]
        }
        #[cfg(not(feature = "lua"))]
        {
            Vec::new()
        }
    };

    Ok(ResolvedPackage {
        id: package_id.clone(),
        repository: repository_id.clone(),
        name: metadata.display_name_for(package_id),
        installed,
        permissions: PackagePermissions::default(),
        source_priority: vec![source_name],
        updates,
        depends: metadata.depends.clone(),
    })
}

fn ensure_ok_status(url: &str, status: u16) -> Result<(), GenericSourceError> {
    if (200..300).contains(&status) {
        Ok(())
    } else {
        Err(GenericSourceError::HttpStatus {
            url: url.to_owned(),
            status,
        })
    }
}

fn extract_regex_matches(text: &str, pattern: &str) -> Result<Vec<String>, GenericSourceError> {
    let re = Regex::new(pattern).map_err(|source| GenericSourceError::InvalidRegex {
        pattern: pattern.to_owned(),
        source,
    })?;
    let has_capture_group = re.captures_len() > 1;
    let mut out = Vec::new();
    for caps in re.captures_iter(text) {
        let matched = if has_capture_group {
            caps.get(1)
        } else {
            caps.get(0)
        };
        if let Some(m) = matched {
            let s = m.as_str().trim();
            if !s.is_empty() {
                out.push(s.to_owned());
            }
        }
    }
    Ok(out)
}

fn evaluate_html_or_xml(
    body: &str,
    css: Option<&str>,
    xpath: Option<&str>,
    is_xml: bool,
    attribute: Option<&str>,
) -> Result<Vec<String>, GenericSourceError> {
    match (css, xpath) {
        (Some(selector_str), None) => {
            let document = scraper::Html::parse_document(body);
            let selector = scraper::Selector::parse(selector_str).map_err(|err| {
                GenericSourceError::InvalidCssSelector {
                    selector: selector_str.to_owned(),
                    detail: format!("{err:?}"),
                }
            })?;
            let mut out = Vec::new();
            for el in document.select(&selector) {
                let text = match attribute {
                    Some(attr) => el.value().attr(attr).unwrap_or_default().trim().to_owned(),
                    None => el.text().collect::<Vec<_>>().join("").trim().to_owned(),
                };
                if !text.is_empty() {
                    out.push(text);
                }
            }
            Ok(out)
        }
        (None, Some(xpath_expr)) => {
            let xml_source = if is_xml {
                body.to_owned()
            } else {
                html_to_well_formed_xml(body)
            };
            let package = sxd_document::parser::parse(&xml_source)
                .map_err(|err| GenericSourceError::XPath(format!("XML parse error: {err}")))?;
            let document = package.as_document();
            let factory = sxd_xpath::Factory::new();
            let compiled = factory
                .build(xpath_expr)
                .map_err(|err| GenericSourceError::XPath(format!("invalid XPath: {err}")))?
                .ok_or_else(|| GenericSourceError::XPath("empty XPath expression".to_owned()))?;
            let context = sxd_xpath::Context::new();
            let value = compiled
                .evaluate(&context, document.root())
                .map_err(|err| GenericSourceError::XPath(format!("evaluation failed: {err}")))?;

            let mut out = Vec::new();
            match value {
                sxd_xpath::Value::Nodeset(nodeset) => {
                    for node in nodeset.document_order() {
                        let s = if let Some(attr) = attribute {
                            match node {
                                sxd_xpath::nodeset::Node::Element(el) => el
                                    .attribute_value(attr)
                                    .unwrap_or_default()
                                    .trim()
                                    .to_owned(),
                                _ => node.string_value().trim().to_owned(),
                            }
                        } else {
                            node.string_value().trim().to_owned()
                        };
                        if !s.is_empty() {
                            out.push(s);
                        }
                    }
                }
                other => {
                    let s = other.into_string().trim().to_owned();
                    if !s.is_empty() {
                        out.push(s);
                    }
                }
            }
            Ok(out)
        }
        (Some(_), Some(_)) => Err(GenericSourceError::InvalidHtmlConfig(
            "specify either 'css' or 'xpath', not both".to_owned(),
        )),
        (None, None) => Err(GenericSourceError::InvalidHtmlConfig(
            "html source requires either 'css' or 'xpath'".to_owned(),
        )),
    }
}

/// Converts an HTML5 document parsed by `scraper` into well-formed XML so
/// `sxd-xpath` can query arbitrary real-world HTML pages.
fn html_to_well_formed_xml(html: &str) -> String {
    let doc = scraper::Html::parse_document(html);
    let mut out = String::with_capacity(html.len() + 64);
    write_node_as_xml(doc.root_element(), &mut out);
    out
}

fn write_node_as_xml(el: scraper::ElementRef<'_>, out: &mut String) {
    let tag = sanitize_xml_name(el.value().name());
    out.push('<');
    out.push_str(&tag);
    let mut seen_attrs = HashSet::new();
    for (name, val) in el.value().attrs() {
        let attr = sanitize_xml_name(name);
        if seen_attrs.insert(attr.clone()) {
            out.push(' ');
            out.push_str(&attr);
            out.push_str("=\"");
            escape_xml_attr(val, out);
            out.push('"');
        }
    }
    out.push('>');
    for child in el.children() {
        match child.value() {
            scraper::node::Node::Text(t) => escape_xml_text(&t.text, out),
            scraper::node::Node::Element(_) => {
                if let Some(child_el) = scraper::ElementRef::wrap(child) {
                    write_node_as_xml(child_el, out);
                }
            }
            _ => {}
        }
    }
    out.push_str("</");
    out.push_str(&tag);
    out.push('>');
}

fn sanitize_xml_name(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for (i, ch) in raw.chars().enumerate() {
        let valid = if i == 0 {
            ch.is_ascii_alphabetic() || ch == '_'
        } else {
            ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.'
        };
        if valid {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "_".to_owned()
    } else {
        out
    }
}

fn escape_xml_text(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            c if is_valid_xml_char(c) => out.push(c),
            _ => {}
        }
    }
}

fn escape_xml_attr(s: &str, out: &mut String) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            c if is_valid_xml_char(c) => out.push(c),
            _ => {}
        }
    }
}

fn is_valid_xml_char(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\r' | '\u{20}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}' | '\u{10000}'..='\u{10FFFF}')
}

const MAX_JQ_INPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_JQ_OUTPUTS: usize = 10_000;
const JQ_TIMEOUT: Duration = Duration::from_secs(5);

fn evaluate_jq(body: &[u8], filter_code: &str) -> Result<Vec<String>, GenericSourceError> {
    if body.len() > MAX_JQ_INPUT_BYTES {
        return Err(GenericSourceError::Jq(format!(
            "JSON input exceeded {MAX_JQ_INPUT_BYTES} bytes"
        )));
    }
    // Bound leaked work: a timed-out evaluation keeps running on its thread
    // (Rust cannot kill threads). Only evaluations that already timed out and
    // are still running count against the cap, so normal parallel evaluations
    // are not rejected.
    static JQ_LEAKED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    const MAX_JQ_LEAKED: usize = 2;
    const RUNNING: u8 = 0;
    const TIMED_OUT: u8 = 1;
    const FINISHED: u8 = 2;
    if JQ_LEAKED.load(std::sync::atomic::Ordering::SeqCst) >= MAX_JQ_LEAKED {
        return Err(GenericSourceError::Jq(
            "too many timed-out jq evaluations still running; try again later".to_owned(),
        ));
    }
    let body = body.to_vec();
    let filter_code = filter_code.to_owned();
    let (tx, rx) = std::sync::mpsc::channel();
    let state = std::sync::Arc::new(std::sync::atomic::AtomicU8::new(RUNNING));
    let worker_state = std::sync::Arc::clone(&state);
    std::thread::spawn(move || {
        struct Done(std::sync::Arc<std::sync::atomic::AtomicU8>);
        impl Drop for Done {
            fn drop(&mut self) {
                let prev = self.0.swap(FINISHED, std::sync::atomic::Ordering::SeqCst);
                if prev == TIMED_OUT {
                    JQ_LEAKED.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
        }
        let _done = Done(worker_state);
        let _ = tx.send(evaluate_jq_inner(&body, &filter_code));
    });
    match rx.recv_timeout(JQ_TIMEOUT) {
        Ok(result) => result,
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
            if state
                .compare_exchange(
                    RUNNING,
                    TIMED_OUT,
                    std::sync::atomic::Ordering::SeqCst,
                    std::sync::atomic::Ordering::SeqCst,
                )
                .is_ok()
            {
                JQ_LEAKED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            Err(GenericSourceError::Jq(format!(
                "jq evaluation exceeded {}s",
                JQ_TIMEOUT.as_secs()
            )))
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(GenericSourceError::Jq(
            format!("jq evaluation exceeded {}s", JQ_TIMEOUT.as_secs()),
        )),
    }
}

fn evaluate_jq_inner(body: &[u8], filter_code: &str) -> Result<Vec<String>, GenericSourceError> {
    use jaq_core::load::{Arena, File, Loader};
    use jaq_core::{data, unwrap_valr, Compiler, Ctx, Vars};
    use jaq_json::{read, Val};

    let input = read::parse_single(body)
        .map_err(|err| GenericSourceError::Jq(format!("JSON parse error: {err:?}")))?;
    let program = File {
        code: filter_code,
        path: (),
    };
    let defs = jaq_core::defs()
        .chain(jaq_std::defs())
        .chain(jaq_json::defs());
    // `env` (and `$ENV`, which jq defines as `env`) is removed at the
    // interpreter level so no filter syntax can read process environment.
    let funs = jaq_core::funs()
        .chain(jaq_std::funs().filter(|f| f.0 != "env"))
        .chain(jaq_json::funs());

    let loader = Loader::new(defs);
    let arena = Arena::default();
    let modules = loader
        .load(&arena, program)
        .map_err(|errs| GenericSourceError::Jq(format!("parse error: {errs:?}")))?;
    let filter = Compiler::default()
        .with_funs(funs)
        .compile(modules)
        .map_err(|errs| GenericSourceError::Jq(format!("compile error: {errs:?}")))?;

    let ctx = Ctx::<data::JustLut<Val>>::new(&filter.lut, Vars::new([]));
    let mut out = Vec::new();
    for item in filter.id.run((ctx, input)).map(unwrap_valr) {
        let val = item.map_err(|err| GenericSourceError::Jq(format!("runtime error: {err}")))?;
        collect_jaq_strings(&val, &mut out);
        if out.len() > MAX_JQ_OUTPUTS {
            return Err(GenericSourceError::Jq(format!(
                "jq output exceeded {MAX_JQ_OUTPUTS} values"
            )));
        }
    }
    Ok(out)
}

fn collect_jaq_strings(val: &jaq_json::Val, out: &mut Vec<String>) {
    use jaq_json::Val;
    match val {
        Val::TStr(bytes) | Val::BStr(bytes) => {
            let s = String::from_utf8_lossy(bytes).trim().to_owned();
            if !s.is_empty() {
                out.push(s);
            }
        }
        Val::Num(n) => {
            out.push(n.to_string());
        }
        Val::Arr(arr) => {
            for elem in arr.iter() {
                collect_jaq_strings(elem, out);
            }
        }
        Val::Null | Val::Bool(_) | Val::Obj(_) => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn is_sensitive_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "authorization" | "cookie" | "proxy-authorization"
    )
}

fn kill_command_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pid = child.id() as i32;
        if pid > 0 {
            unsafe {
                kill(-pid, SIGKILL);
            }
        }
    }
    let _ = child.kill();
}

#[cfg(unix)]
const SIGKILL: i32 = 9;

#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, sig: i32) -> i32;
}

fn execute_guarded_command(
    data_dir: Option<&Path>,
    program: &str,
    args: &[String],
    use_shell: bool,
    timeout_secs: Option<u64>,
    max_output_bytes: Option<usize>,
    working_dir: Option<&str>,
) -> Result<String, GenericSourceError> {
    let data_dir = data_dir.ok_or(GenericSourceError::CommandRequiresDataDir)?;
    if let Some(dir) = working_dir {
        if !Path::new(dir).is_absolute() {
            return Err(GenericSourceError::CommandRejected {
                detail: format!("working_dir '{dir}' must be an absolute path"),
            });
        }
    }
    if !use_shell && program.contains('/') && !Path::new(program).is_absolute() {
        return Err(GenericSourceError::CommandRejected {
            detail: format!(
                "relative program path '{program}' is not allowed; use an absolute path"
            ),
        });
    }

    let perm_id = command_permission_id(program, args, use_shell, working_dir);
    permissions::require_ids(data_dir, &[perm_id])?;

    let timeout_secs = timeout_secs
        .unwrap_or(DEFAULT_COMMAND_TIMEOUT_SECS)
        .clamp(1, MAX_COMMAND_TIMEOUT_SECS);
    let max_output_bytes = max_output_bytes
        .unwrap_or(DEFAULT_COMMAND_MAX_OUTPUT_BYTES)
        .clamp(1, MAX_COMMAND_OUTPUT_BYTES);

    let mut cmd = if use_shell {
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(program);
        c
    } else {
        // Run exactly the executable the grant was bound to.
        let resolved = getter_core::generic_source::resolve_command_program(program)
            .unwrap_or_else(|| program.to_owned());
        let mut c = Command::new(resolved);
        c.args(args);
        c
    };
    if let Some(dir) = working_dir {
        cmd.current_dir(dir);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd
        .spawn()
        .map_err(|source| GenericSourceError::CommandSpawn {
            program: program.to_owned(),
            source,
        })?;

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let overflowed = Arc::new(AtomicBool::new(false));
    let overflowed_reader = Arc::clone(&overflowed);
    let stdout_handle = std::thread::spawn(move || -> Vec<u8> {
        let Some(mut pipe) = stdout_pipe else {
            return Vec::new();
        };
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len().saturating_add(n) > max_output_bytes {
                        overflowed_reader.store(true, Ordering::SeqCst);
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(_) => break,
            }
        }
        buf
    });

    let stderr_handle = std::thread::spawn(move || -> Vec<u8> {
        let Some(pipe) = stderr_pipe else {
            return Vec::new();
        };
        let mut buf = Vec::new();
        let _ = pipe.take(8192).read_to_end(&mut buf);
        buf
    });

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let status = loop {
        if overflowed.load(Ordering::SeqCst) {
            kill_command_tree(&mut child);
            let _ = child.wait();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(GenericSourceError::CommandOutputLimit {
                limit_bytes: max_output_bytes,
            });
        }
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_command_tree(&mut child);
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(GenericSourceError::CommandTimeout { timeout_secs });
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(source) => {
                kill_command_tree(&mut child);
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(GenericSourceError::CommandSpawn {
                    program: program.to_owned(),
                    source,
                });
            }
        }
    };

    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();
    if overflowed.load(Ordering::SeqCst) {
        return Err(GenericSourceError::CommandOutputLimit {
            limit_bytes: max_output_bytes,
        });
    }

    if !status.success() {
        return Err(GenericSourceError::CommandFailed {
            program: program.to_owned(),
            status: status.code(),
            stderr: String::from_utf8_lossy(&stderr_bytes).trim().to_owned(),
        });
    }

    Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
}

fn is_prerelease_version(version: &str) -> bool {
    let lower = version.to_ascii_lowercase();
    if lower.contains('~') {
        return true;
    }
    for token in [
        "-alpha",
        ".alpha",
        "-beta",
        ".beta",
        "-rc",
        ".rc",
        "-pre",
        ".pre",
        "-dev",
        ".dev",
        "-snapshot",
        "-nightly",
        "-canary",
        "-next",
        "-exp",
    ] {
        if lower.contains(token) {
            return true;
        }
    }
    // PEP 440 style: 1.0a1, 1.0b2, 1.0rc1, 1.0dev0
    let bytes = lower.as_bytes();
    for i in 1..bytes.len() {
        if bytes[i - 1].is_ascii_digit() {
            let rest = &lower[i..];
            if (rest.starts_with('a') || rest.starts_with('b'))
                && rest.as_bytes().get(1).is_some_and(u8::is_ascii_digit)
            {
                return true;
            }
            if rest.starts_with("rc") && rest.as_bytes().get(2).is_some_and(u8::is_ascii_digit) {
                return true;
            }
        }
    }
    false
}

fn filter_and_sort_versions(
    raw: Vec<String>,
    opts: &VersionFilterOptions,
) -> Result<Vec<String>, GenericSourceError> {
    let include_re = match &opts.include_regex {
        Some(pat) => Some(
            Regex::new(pat).map_err(|source| GenericSourceError::InvalidRegex {
                pattern: pat.clone(),
                source,
            })?,
        ),
        None => None,
    };
    let exclude_re = match &opts.exclude_regex {
        Some(pat) => Some(
            Regex::new(pat).map_err(|source| GenericSourceError::InvalidRegex {
                pattern: pat.clone(),
                source,
            })?,
        ),
        None => None,
    };

    let mut seen = HashSet::new();
    let mut versions = Vec::new();
    for item in raw {
        let mut v = item.trim().to_owned();
        if let Some(prefix) = &opts.prefix {
            if let Some(stripped) = v.strip_prefix(prefix.as_str()) {
                v = stripped.to_owned();
            } else {
                continue;
            }
        }
        if v.is_empty() {
            continue;
        }
        if !opts.include_prereleases && is_prerelease_version(&v) {
            continue;
        }
        if let Some(re) = &include_re {
            if !re.is_match(&v) {
                continue;
            }
        }
        if let Some(re) = &exclude_re {
            if re.is_match(&v) {
                continue;
            }
        }
        if seen.insert(v.clone()) {
            versions.push(v);
        }
    }

    versions.sort_by(|a, b| compare_versions(b, a));
    let limit = opts.limit.unwrap_or(DEFAULT_VERSION_LIMIT);
    versions.truncate(limit);
    Ok(versions)
}
