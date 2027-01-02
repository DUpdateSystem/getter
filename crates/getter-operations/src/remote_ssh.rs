//! SSH remote update checks.
//!
//! Runs a `getter` CLI check on a remote host over SSH and returns its JSON
//! envelope. Flow:
//!
//! 1. Detect the remote OS and architecture. The remote login shell may be a
//!    POSIX shell, `cmd.exe`, or PowerShell, so detection probes `uname` first
//!    and falls back to Windows environment probes.
//! 2. Resolve the remote cache directory with the same platform conventions as
//!    the `directories` crate (XDG on Linux/FreeBSD, `~/Library/Caches` on
//!    macOS, `%LOCALAPPDATA%` on Windows), then stage
//!    `<cache>/upa/getter/<version>/<os>-<arch>/getter[.exe]`.
//! 3. Pick the binary for the *remote* target. The local executable is only
//!    reused when both OS and architecture match. Otherwise a matching release
//!    binary is taken from the local download cache or downloaded from
//!    `DUpdateSystem/getter` releases and verified with SHA-256, then uploaded,
//!    so remote hosts without GitHub access still work.
//! 4. Run `<staged> --data-dir <dir> --json <args...>` with every word quoted
//!    for the detected remote shell, and parse the JSON envelope from stdout.
//!
//! Transport is abstracted behind [`RemoteTransport`] so other transports can be
//! added later. The default is OpenSSH `ssh`; any custom command that runs a
//! command on a remote host with stdin/stdout/stderr pipes (`et`, `mosh`,
//! `tailscale ssh`, ...) can be used instead. Binary staging streams the file
//! over the remote command's stdin, so no `scp`/`sftp` is required.
//!
//! Remote shell syntax is limited to two families: POSIX `sh` (Linux, macOS,
//! FreeBSD, Git Bash) and PowerShell (Windows). When a Windows OpenSSH host
//! still uses `cmd.exe` as its default shell, the PowerShell script is sent
//! through `powershell -EncodedCommand`, which `cmd.exe` passes through unchanged.
//!
//! Connections are outbound only: nothing listens on a local or remote port.

use crate::credentials_registry;
use crate::git::EphemeralSshAuthGuard;
use crate::provider_secrets::lookup_multiline_secret;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

/// Version segment used in local and remote staging paths.
pub const GETTER_VERSION: &str = env!("CARGO_PKG_VERSION");
const RELEASE_BASE: &str = "https://github.com/DUpdateSystem/getter/releases/download";
const HOSTS_FILE_REL: &str = "etc/remote_hosts.json";

// ---------------------------------------------------------------------------
// Targets
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RemoteOs {
    Linux,
    Macos,
    Freebsd,
    Windows,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RemoteArch {
    #[serde(rename = "x86_64")]
    X86_64,
    #[serde(rename = "aarch64")]
    Aarch64,
}

impl RemoteOs {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Linux => "linux",
            Self::Macos => "macos",
            Self::Freebsd => "freebsd",
            Self::Windows => "windows",
        }
    }

    pub fn is_unix(self) -> bool {
        !matches!(self, Self::Windows)
    }
}

impl RemoteArch {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::X86_64 => "x86_64",
            Self::Aarch64 => "aarch64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub os: RemoteOs,
    pub arch: RemoteArch,
}

impl Target {
    pub fn label(self) -> String {
        format!("{}-{}", self.os.as_str(), self.arch.as_str())
    }

    /// Remote file name of the staged getter binary.
    pub fn binary_name(self) -> &'static str {
        if self.os == RemoteOs::Windows {
            "getter.exe"
        } else {
            "getter"
        }
    }

    /// Release asset name for this target.
    pub fn asset_name(self) -> String {
        let suffix = if self.os == RemoteOs::Windows {
            ".exe"
        } else {
            ""
        };
        format!("getter-{}{suffix}", self.label())
    }
}

/// The target this process was built for.
pub fn local_target() -> Option<Target> {
    let os = if cfg!(target_os = "linux") {
        RemoteOs::Linux
    } else if cfg!(target_os = "macos") {
        RemoteOs::Macos
    } else if cfg!(target_os = "freebsd") {
        RemoteOs::Freebsd
    } else if cfg!(target_os = "windows") {
        RemoteOs::Windows
    } else {
        return None;
    };
    let arch = if cfg!(target_arch = "x86_64") {
        RemoteArch::X86_64
    } else if cfg!(target_arch = "aarch64") {
        RemoteArch::Aarch64
    } else {
        return None;
    };
    Some(Target { os, arch })
}

fn parse_os(raw: &str) -> Option<RemoteOs> {
    let value = raw.trim().to_ascii_lowercase();
    if value == "linux" {
        Some(RemoteOs::Linux)
    } else if value == "darwin" {
        Some(RemoteOs::Macos)
    } else if value == "freebsd" {
        Some(RemoteOs::Freebsd)
    } else if value == "windows_nt"
        || value.starts_with("mingw")
        || value.starts_with("msys")
        || value.starts_with("cygwin")
        || value.starts_with("windows")
    {
        Some(RemoteOs::Windows)
    } else {
        None
    }
}

fn parse_arch(raw: &str) -> Option<RemoteArch> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "x86_64" | "amd64" | "x64" => Some(RemoteArch::X86_64),
        "aarch64" | "arm64" => Some(RemoteArch::Aarch64),
        _ => None,
    }
}

/// Shell family that evaluates commands on the remote host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RemoteShell {
    Posix,
    /// Windows host whose login shell is PowerShell.
    Powershell,
    /// Windows host whose login shell is `cmd.exe`; PowerShell is invoked via `-EncodedCommand`.
    PowershellViaCmd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemotePlatform {
    pub target: Target,
    pub shell: RemoteShell,
}

/// Parses `uname -s` / `uname -m` output (two non-empty lines).
pub fn parse_uname_output(stdout: &str) -> Option<Target> {
    let lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 2 {
        return None;
    }
    Some(Target {
        os: parse_os(lines[0])?,
        arch: parse_arch(lines[1])?,
    })
}

/// Parses Windows environment probe output: `OS`, `PROCESSOR_ARCHITECTURE`,
/// and optionally `PROCESSOR_ARCHITEW6432` (set for 32-bit processes on 64-bit Windows).
pub fn parse_windows_probe_output(stdout: &str) -> Option<Target> {
    let lines: Vec<&str> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    if lines.len() < 2 || parse_os(lines[0]) != Some(RemoteOs::Windows) {
        return None;
    }
    let wow = lines.get(2).copied().unwrap_or("");
    let arch = if !wow.is_empty() && !wow.starts_with('%') {
        parse_arch(wow)
    } else {
        None
    }
    .or_else(|| parse_arch(lines[1]))?;
    Some(Target {
        os: RemoteOs::Windows,
        arch,
    })
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteError {
    /// Stable machine-readable code, e.g. `ssh_auth_failed`, `host_key_failed`,
    /// `staging_failed`, `checksum_mismatch`, `binary_unavailable`,
    /// `remote_execution_failed`, `invalid_request`.
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl RemoteError {
    pub fn new(code: &str, message: impl Into<String>) -> Self {
        Self {
            code: code.to_owned(),
            message: message.into(),
            detail: None,
        }
    }

    pub fn with_detail(mut self, detail: impl Into<String>) -> Self {
        let detail = detail.into();
        if !detail.trim().is_empty() {
            self.detail = Some(detail);
        }
        self
    }
}

impl std::fmt::Display for RemoteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for RemoteError {}

// ---------------------------------------------------------------------------
// Cache directories
// ---------------------------------------------------------------------------

/// Environment values that influence platform cache directory resolution.
#[derive(Debug, Clone, Default)]
pub struct CacheEnv {
    pub home: Option<String>,
    pub xdg_cache_home: Option<String>,
    pub local_app_data: Option<String>,
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.filter(|v| !v.trim().is_empty())
}

fn join_path(base: &str, parts: &[&str], windows: bool) -> String {
    let sep = if windows { '\\' } else { '/' };
    let mut out = base.trim_end_matches(['/', '\\']).to_owned();
    for part in parts {
        out.push(sep);
        out.push_str(part);
    }
    out
}

/// Platform-standard user cache directory, matching `directories::BaseDirs::cache_dir`.
pub fn platform_cache_base(os: RemoteOs, env: &CacheEnv) -> Result<String, RemoteError> {
    let home = non_empty(env.home.clone());
    match os {
        RemoteOs::Linux | RemoteOs::Freebsd => {
            if let Some(xdg) = non_empty(env.xdg_cache_home.clone()) {
                if xdg.starts_with('/') {
                    return Ok(xdg);
                }
            }
            home.map(|h| join_path(&h, &[".cache"], false))
                .ok_or_else(|| RemoteError::new("cache_unresolved", "remote HOME is not set"))
        }
        RemoteOs::Macos => home
            .map(|h| join_path(&h, &["Library", "Caches"], false))
            .ok_or_else(|| RemoteError::new("cache_unresolved", "remote HOME is not set")),
        RemoteOs::Windows => non_empty(env.local_app_data.clone())
            .ok_or_else(|| RemoteError::new("cache_unresolved", "remote LOCALAPPDATA is not set")),
    }
}

/// `<platform cache>/upa/getter` on the local machine, resolved with the
/// `directories` crate.
pub fn local_upa_cache_dir() -> Result<PathBuf, RemoteError> {
    let dirs = directories::BaseDirs::new().ok_or_else(|| {
        RemoteError::new("cache_unresolved", "cannot resolve local home directory")
    })?;
    Ok(dirs.cache_dir().join("upa").join("getter"))
}

// ---------------------------------------------------------------------------
// Binary inspection and selection
// ---------------------------------------------------------------------------

/// Reads the OS/architecture of an executable from its ELF, Mach-O, or PE header.
pub fn inspect_binary_target(bytes: &[u8]) -> Option<Target> {
    if bytes.len() >= 20 && bytes[..4] == [0x7f, b'E', b'L', b'F'] {
        let le = bytes[5] == 1;
        let read16 = |b: &[u8]| {
            if le {
                u16::from_le_bytes([b[0], b[1]])
            } else {
                u16::from_be_bytes([b[0], b[1]])
            }
        };
        let machine = read16(&bytes[18..20]);
        let arch = match machine {
            62 => RemoteArch::X86_64,
            183 => RemoteArch::Aarch64,
            _ => return None,
        };
        // ELF OSABI: 9 is FreeBSD. Otherwise assume Linux.
        let os = if bytes[7] == 9 {
            RemoteOs::Freebsd
        } else {
            RemoteOs::Linux
        };
        return Some(Target { os, arch });
    }
    if bytes.len() >= 8 {
        let magic = &bytes[..4];
        let is_macho = matches!(
            magic,
            [0xcf, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xcf] | [0xca, 0xfe, 0xba, 0xbe]
        );
        if is_macho {
            let le = magic == [0xcf, 0xfa, 0xed, 0xfe];
            let fat = magic == [0xca, 0xfe, 0xba, 0xbe];
            let cpu = if fat {
                if bytes.len() < 12 {
                    return None;
                }
                u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]])
            } else if le {
                u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
            } else {
                u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]])
            };
            let arch = match cpu {
                0x0100_0007 => RemoteArch::X86_64,
                0x0100_000c => RemoteArch::Aarch64,
                _ => return None,
            };
            return Some(Target {
                os: RemoteOs::Macos,
                arch,
            });
        }
    }
    if bytes.len() >= 0x40 && bytes[..2] == *b"MZ" {
        let pe_off =
            u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
        if bytes.len() >= pe_off + 6 && bytes[pe_off..pe_off + 4] == [b'P', b'E', 0, 0] {
            let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
            let arch = match machine {
                0x8664 => RemoteArch::X86_64,
                0xaa64 => RemoteArch::Aarch64,
                _ => return None,
            };
            return Some(Target {
                os: RemoteOs::Windows,
                arch,
            });
        }
    }
    None
}

/// Where the binary staged on the remote comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinarySource {
    /// The running local getter executable (only when OS and arch both match).
    LocalExecutable,
    /// A previously downloaded release binary in the local cache.
    LocalDownloadCache,
    /// A binary supplied in a local directory of release binaries.
    LocalBinaryDir,
    /// Downloaded from GitHub releases.
    ReleaseDownload,
}

/// True only when the local executable can run on the remote target.
pub fn can_reuse_local_binary(local: Option<Target>, remote: Target) -> bool {
    local == Some(remote)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Finds `asset` in a `SHA256SUMS` file (`<hex>  <name>` or `<hex> *<name>`).
pub fn checksum_for_asset(sums: &str, asset: &str) -> Option<String> {
    for line in sums.lines() {
        let mut parts = line.split_whitespace();
        let (Some(hash), Some(name)) = (parts.next(), parts.next()) else {
            continue;
        };
        let name = name.trim_start_matches('*');
        let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
        if name == asset && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

/// Downloads release files. Abstracted for tests.
pub trait ReleaseFetcher {
    fn fetch(&self, url: &str) -> Result<Vec<u8>, RemoteError>;
}

pub struct HttpReleaseFetcher;

impl ReleaseFetcher for HttpReleaseFetcher {
    fn fetch(&self, url: &str) -> Result<Vec<u8>, RemoteError> {
        let response = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(120))
            .build()
            .and_then(|client| client.get(url).send())
            .map_err(|e| RemoteError::new("binary_unavailable", format!("download failed: {e}")))?;
        if !response.status().is_success() {
            return Err(RemoteError::new(
                "binary_unavailable",
                format!(
                    "download failed: HTTP {} for {url}",
                    response.status().as_u16()
                ),
            ));
        }
        response
            .bytes()
            .map(|b| b.to_vec())
            .map_err(|e| RemoteError::new("binary_unavailable", format!("download failed: {e}")))
    }
}

#[derive(Debug, Clone)]
pub struct ResolvedBinary {
    pub bytes: Vec<u8>,
    pub sha256: String,
    pub source: BinarySource,
}

/// Resolves the getter binary for `remote`.
#[allow(clippy::too_many_arguments)]
pub fn resolve_binary(
    remote: Target,
    local: Option<Target>,
    local_binary: Option<&Path>,
    binary_dir: Option<&Path>,
    local_cache: &Path,
    version: &str,
    release_base: &str,
    fetcher: &dyn ReleaseFetcher,
) -> Result<ResolvedBinary, RemoteError> {
    if can_reuse_local_binary(local, remote) {
        if let Some(path) = local_binary {
            if let Ok(bytes) = fs::read(path) {
                if inspect_binary_target(&bytes) == Some(remote) {
                    let sha256 = sha256_hex(&bytes);
                    return Ok(ResolvedBinary {
                        bytes,
                        sha256,
                        source: BinarySource::LocalExecutable,
                    });
                }
            }
        }
    }

    let cached = local_cache
        .join("binaries")
        .join(version)
        .join(remote.label())
        .join(remote.binary_name());
    if let Ok(bytes) = fs::read(&cached) {
        if inspect_binary_target(&bytes) == Some(remote) {
            let sha256 = sha256_hex(&bytes);
            return Ok(ResolvedBinary {
                bytes,
                sha256,
                source: BinarySource::LocalDownloadCache,
            });
        }
    }

    if let Some(dir) = binary_dir {
        let candidate = dir.join(remote.asset_name());
        if let Ok(bytes) = fs::read(&candidate) {
            if inspect_binary_target(&bytes) != Some(remote) {
                return Err(RemoteError::new(
                    "binary_mismatch",
                    format!(
                        "{} is not a {} getter binary",
                        candidate.display(),
                        remote.label()
                    ),
                ));
            }
            let sha256 = sha256_hex(&bytes);
            return Ok(ResolvedBinary {
                bytes,
                sha256,
                source: BinarySource::LocalBinaryDir,
            });
        }
    }

    let base = format!("{}/v{version}", release_base.trim_end_matches('/'));
    let asset = remote.asset_name();
    let sums = fetcher.fetch(&format!("{base}/SHA256SUMS")).map_err(|e| {
        RemoteError::new(
            "binary_unavailable",
            format!(
                "no getter binary for {} is available locally and the release checksums could not be fetched",
                remote.label()
            ),
        )
        .with_detail(e.message)
    })?;
    let sums = String::from_utf8_lossy(&sums);
    let expected = checksum_for_asset(&sums, &asset).ok_or_else(|| {
        RemoteError::new(
            "binary_unavailable",
            format!("release checksums do not list {asset}"),
        )
    })?;
    let bytes = fetcher.fetch(&format!("{base}/{asset}"))?;
    let actual = sha256_hex(&bytes);
    if actual != expected {
        return Err(RemoteError::new(
            "checksum_mismatch",
            format!("downloaded {asset} does not match SHA256SUMS"),
        )
        .with_detail(format!("expected {expected}, got {actual}")));
    }
    if inspect_binary_target(&bytes) != Some(remote) {
        return Err(RemoteError::new(
            "binary_mismatch",
            format!("downloaded {asset} is not a {} executable", remote.label()),
        ));
    }
    if let Some(parent) = cached.parent() {
        let _ = getter_core::private_dirs::create_dir_all(parent);
        let tmp = cached.with_extension("part");
        if fs::write(&tmp, &bytes).is_ok() {
            let _ = fs::rename(&tmp, &cached);
        }
    }
    Ok(ResolvedBinary {
        bytes,
        sha256: actual,
        source: BinarySource::ReleaseDownload,
    })
}

// ---------------------------------------------------------------------------
// Remote command quoting
// ---------------------------------------------------------------------------

fn reject_control(value: &str, what: &str) -> Result<(), RemoteError> {
    if value.chars().any(|c| c.is_control()) {
        return Err(RemoteError::new(
            "invalid_request",
            format!("{what} must not contain control characters"),
        ));
    }
    Ok(())
}

/// Quotes one word for the remote shell so it is passed literally.
pub fn quote_remote_word(shell: RemoteShell, word: &str) -> Result<String, RemoteError> {
    reject_control(word, "remote argument")?;
    Ok(match shell {
        RemoteShell::Posix => format!("'{}'", word.replace('\'', "'\\''")),
        RemoteShell::Powershell | RemoteShell::PowershellViaCmd => {
            format!("'{}'", word.replace('\'', "''"))
        }
    })
}

fn join_remote_words(shell: RemoteShell, words: &[String]) -> Result<String, RemoteError> {
    let quoted = words
        .iter()
        .map(|w| quote_remote_word(shell, w))
        .collect::<Result<Vec<_>, _>>()?;
    let joined = quoted.join(" ");
    Ok(match shell {
        // PowerShell needs the call operator to execute a quoted path.
        RemoteShell::Powershell | RemoteShell::PowershellViaCmd => format!("& {joined}"),
        _ => joined,
    })
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct ExecOutput {
    pub status: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: String,
}

impl ExecOutput {
    pub fn success(&self) -> bool {
        self.status == Some(0)
    }

    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
}

/// A remote command transport. SSH is the only implementation for now.
///
/// Implementations must be purely outbound (client connection plus
/// stdin/stdout/stderr or a subsystem channel) and never listen on a port.
pub trait RemoteTransport {
    /// Runs `command` on the remote host, optionally feeding `stdin`.
    fn exec(&self, command: &str, stdin: Option<&[u8]>) -> Result<ExecOutput, RemoteError>;
}

/// SSH connection settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SshTarget {
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
}

fn validate_ssh_target(target: &SshTarget) -> Result<(), RemoteError> {
    let host = target.host.trim();
    if host.is_empty() {
        return Err(RemoteError::new("invalid_request", "host is required"));
    }
    reject_control(host, "host")?;
    if host.starts_with('-')
        || host
            .chars()
            .any(|c| c.is_whitespace() || "@/\\".contains(c))
    {
        return Err(RemoteError::new("invalid_request", "invalid SSH host"));
    }
    if let Some(user) = target
        .user
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
    {
        reject_control(user, "username")?;
        if user.starts_with('-')
            || user
                .chars()
                .any(|c| c.is_whitespace() || "@:/\\".contains(c))
        {
            return Err(RemoteError::new("invalid_request", "invalid SSH username"));
        }
    }
    if target.port == Some(0) {
        return Err(RemoteError::new("invalid_request", "invalid SSH port"));
    }
    Ok(())
}

fn classify_ssh_failure(output: &ExecOutput) -> Option<RemoteError> {
    if output.status != Some(255) {
        return None;
    }
    let err = output.stderr.to_ascii_lowercase();
    let detail = output.stderr.trim().to_owned();
    let (code, message) = if err.contains("host key verification failed")
        || err.contains("remote host identification has changed")
    {
        ("host_key_failed", "SSH host key verification failed")
    } else if err.contains("permission denied")
        || err.contains("no supported authentication")
        || err.contains("too many authentication failures")
    {
        ("ssh_auth_failed", "SSH authentication failed")
    } else if err.contains("could not resolve hostname")
        || err.contains("name or service not known")
    {
        ("ssh_connect_failed", "SSH host could not be resolved")
    } else {
        ("ssh_connect_failed", "SSH connection failed")
    };
    Some(RemoteError::new(code, message).with_detail(detail))
}

/// OpenSSH-backed transport using `ssh` with strict argv (no local shell). Only outbound connections are made: no port forwarding, no local
/// listener, no control socket.
pub struct SshTransport {
    target: SshTarget,
    auth: Option<EphemeralSshAuthGuard>,
}

impl SshTransport {
    /// Creates a transport. `private_key`/`passphrase` come from the unified
    /// credentials manager and are written only to a private `0700` temp dir
    /// that is wiped on drop. Without a key, the SSH agent and default
    /// identities are used.
    pub fn new(
        target: SshTarget,
        private_key: Option<&str>,
        passphrase: Option<&str>,
    ) -> Result<Self, RemoteError> {
        validate_ssh_target(&target)?;
        let auth = match private_key {
            Some(key) => Some(EphemeralSshAuthGuard::create(key, passphrase).map_err(|e| {
                RemoteError::new("ssh_auth_failed", format!("cannot prepare SSH key: {e}"))
            })?),
            None => None,
        };
        Ok(Self { target, auth })
    }

    fn destination(&self) -> String {
        match self
            .target
            .user
            .as_deref()
            .map(str::trim)
            .filter(|u| !u.is_empty())
        {
            Some(user) => format!("{user}@{}", self.target.host.trim()),
            None => self.target.host.trim().to_owned(),
        }
    }

    fn askpass(&self) -> Option<PathBuf> {
        let guard = self.auth.as_ref()?;
        let askpass = PathBuf::from(guard.ssh_command()).with_file_name("askpass.sh");
        askpass.exists().then_some(askpass)
    }

    fn envs(&self) -> Vec<(String, String)> {
        match self.askpass() {
            Some(askpass) => vec![
                ("SSH_ASKPASS".to_owned(), askpass.display().to_string()),
                ("SSH_ASKPASS_REQUIRE".to_owned(), "force".to_owned()),
                ("DISPLAY".to_owned(), ":0".to_owned()),
            ],
            None => Vec::new(),
        }
    }

    /// Builds the `ssh` options.
    pub fn client_args(&self) -> Vec<String> {
        let mut args = Vec::new();
        if let Some(guard) = &self.auth {
            args.push("-i".to_owned());
            args.push(guard.key_path().display().to_string());
            args.push("-o".to_owned());
            args.push("IdentitiesOnly=yes".to_owned());
        }
        args.push("-o".to_owned());
        args.push("ConnectTimeout=15".to_owned());
        args.push("-o".to_owned());
        args.push("StrictHostKeyChecking=accept-new".to_owned());
        // Never forward anything: no listeners are created locally or remotely.
        args.push("-o".to_owned());
        args.push("ClearAllForwardings=yes".to_owned());
        args.push("-o".to_owned());
        args.push("ForwardAgent=no".to_owned());
        if self.askpass().is_none() {
            args.push("-o".to_owned());
            args.push("BatchMode=yes".to_owned());
        }
        if let Some(port) = self.target.port {
            args.push("-p".to_owned());
            args.push(port.to_string());
        }
        args
    }
}

fn run_process(
    program: &str,
    args: &[String],
    stdin: Option<&[u8]>,
    envs: &[(String, String)],
) -> Result<ExecOutput, RemoteError> {
    let mut command = Command::new(program);
    command
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        command.env(k, v);
    }
    let mut child = command
        .spawn()
        .map_err(|e| RemoteError::new("ssh_unavailable", format!("cannot start {program}: {e}")))?;
    if let Some(data) = stdin {
        if let Some(mut pipe) = child.stdin.take() {
            let data = data.to_vec();
            std::thread::spawn(move || {
                let _ = pipe.write_all(&data);
            });
        }
    }
    let output = child
        .wait_with_output()
        .map_err(|e| RemoteError::new("ssh_connect_failed", format!("{program} failed: {e}")))?;
    Ok(ExecOutput {
        status: output.status.code(),
        stdout: output.stdout,
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

fn check_custom_argv(argv: &[String]) -> Result<(), RemoteError> {
    if argv.is_empty() || argv[0].trim().is_empty() {
        return Err(RemoteError::new(
            "invalid_request",
            "custom remote shell command is empty",
        ));
    }
    for word in argv {
        reject_control(word, "custom remote shell command")?;
    }
    if argv[0].trim_start().starts_with('-') {
        return Err(RemoteError::new(
            "invalid_request",
            "custom remote shell command must start with a program name",
        ));
    }
    Ok(())
}

/// Splits a custom remote shell command line into argv, honoring single and
/// double quotes. No local shell expansion is performed.
pub fn split_command_line(line: &str) -> Result<Vec<String>, RemoteError> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut has = false;
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '\'' || c == '"' => {
                quote = Some(c);
                has = true;
            }
            None if c.is_whitespace() => {
                if has {
                    out.push(std::mem::take(&mut cur));
                    has = false;
                }
            }
            None => {
                cur.push(c);
                has = true;
            }
        }
    }
    if quote.is_some() {
        return Err(RemoteError::new(
            "invalid_request",
            "unterminated quote in custom remote shell command",
        ));
    }
    if has {
        out.push(cur);
    }
    check_custom_argv(&out)?;
    Ok(out)
}

/// Runs the remote command through a user-supplied program such as `et`,
/// `mosh`, or `tailscale ssh`. The remote command is appended as the last
/// argument, or substituted for `{command}` wherever that placeholder appears.
/// Executed directly (no local shell), outbound pipes only.
pub struct CustomCommandTransport {
    argv: Vec<String>,
}

impl CustomCommandTransport {
    pub fn new(argv: Vec<String>) -> Result<Self, RemoteError> {
        check_custom_argv(&argv)?;
        Ok(Self { argv })
    }

    pub fn argv_for(&self, command: &str) -> Vec<String> {
        if self.argv.iter().any(|a| a.contains("{command}")) {
            self.argv
                .iter()
                .map(|a| a.replace("{command}", command))
                .collect()
        } else {
            let mut v = self.argv.clone();
            v.push(command.to_owned());
            v
        }
    }
}

impl RemoteTransport for CustomCommandTransport {
    fn exec(&self, command: &str, stdin: Option<&[u8]>) -> Result<ExecOutput, RemoteError> {
        let argv = self.argv_for(command);
        let output = run_process(&argv[0], &argv[1..], stdin, &[])?;
        if output.status == Some(255) {
            if let Some(err) = classify_ssh_failure(&output) {
                return Err(err);
            }
        }
        Ok(output)
    }
}

impl RemoteTransport for SshTransport {
    fn exec(&self, command: &str, stdin: Option<&[u8]>) -> Result<ExecOutput, RemoteError> {
        let mut args = self.client_args();
        args.push("--".to_owned());
        args.push(self.destination());
        args.push(command.to_owned());
        let output = run_process("ssh", &args, stdin, &self.envs())?;
        if let Some(err) = classify_ssh_failure(&output) {
            return Err(err);
        }
        Ok(output)
    }
}

// ---------------------------------------------------------------------------
// Saved hosts
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteHost {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub label: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Unified credentials manager entry id of an SSH key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_id: Option<String>,
    /// Optional remote cache root (the `upa/getter` directory). Defaults to the
    /// remote platform-standard cache.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_cache_dir: Option<String>,
    /// Optional remote getter data dir. Defaults to `<cache root>/data`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_data_dir: Option<String>,
    /// Optional custom remote shell command argv instead of `ssh`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell_command: Option<Vec<String>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct HostsDoc {
    #[serde(default)]
    hosts: Vec<RemoteHost>,
}

fn hosts_path(data_dir: &Path) -> PathBuf {
    data_dir.join(HOSTS_FILE_REL)
}

pub fn list_remote_hosts(data_dir: &Path) -> Result<Vec<RemoteHost>, RemoteError> {
    match fs::read_to_string(hosts_path(data_dir)) {
        Ok(text) => serde_json::from_str::<HostsDoc>(&text)
            .map(|d| d.hosts)
            .map_err(|e| {
                RemoteError::new("storage_failed", format!("invalid remote hosts file: {e}"))
            }),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(RemoteError::new(
            "storage_failed",
            format!("cannot read remote hosts: {e}"),
        )),
    }
}

fn save_remote_hosts(data_dir: &Path, hosts: &[RemoteHost]) -> Result<(), RemoteError> {
    let path = hosts_path(data_dir);
    if let Some(parent) = path.parent() {
        getter_core::private_dirs::create_dir_all(parent).map_err(|e| {
            RemoteError::new("storage_failed", format!("cannot create etc dir: {e}"))
        })?;
    }
    let text = serde_json::to_string_pretty(&HostsDoc {
        hosts: hosts.to_vec(),
    })
    .map_err(|e| RemoteError::new("storage_failed", e.to_string()))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, text)
        .and_then(|_| fs::rename(&tmp, &path))
        .map_err(|e| RemoteError::new("storage_failed", format!("cannot write remote hosts: {e}")))
}

pub fn upsert_remote_host(
    data_dir: &Path,
    mut host: RemoteHost,
) -> Result<RemoteHost, RemoteError> {
    host.host = host.host.trim().to_owned();
    if let Some(argv) = host.shell_command.as_mut() {
        argv.retain(|a| !a.trim().is_empty());
        if argv.is_empty() {
            host.shell_command = None;
        } else {
            check_custom_argv(argv)?;
        }
    }
    if host.host.is_empty() {
        if let Some(first) = host.shell_command.as_ref().and_then(|argv| argv.first()) {
            host.host = first.clone();
        }
    }
    validate_ssh_target(&SshTarget {
        host: host.host.clone(),
        port: host.port,
        user: host.user.clone(),
    })?;
    for value in [&host.remote_cache_dir, &host.remote_data_dir]
        .into_iter()
        .flatten()
    {
        reject_control(value, "remote path")?;
    }
    let mut hosts = list_remote_hosts(data_dir)?;
    host.id = host.id.trim().to_owned();
    if host.id.is_empty() {
        let mut n = hosts.len() + 1;
        while hosts.iter().any(|h| h.id == format!("host_{n}")) {
            n += 1;
        }
        host.id = format!("host_{n}");
    }
    if host.label.trim().is_empty() {
        host.label = host.host.clone();
    }
    match hosts.iter_mut().find(|h| h.id == host.id) {
        Some(existing) => *existing = host.clone(),
        None => hosts.push(host.clone()),
    }
    save_remote_hosts(data_dir, &hosts)?;
    Ok(host)
}

pub fn delete_remote_host(data_dir: &Path, id: &str) -> Result<bool, RemoteError> {
    let mut hosts = list_remote_hosts(data_dir)?;
    let before = hosts.len();
    hosts.retain(|h| h.id != id);
    let removed = hosts.len() != before;
    if removed {
        save_remote_hosts(data_dir, &hosts)?;
    }
    Ok(removed)
}

/// Loads an SSH private key and passphrase from the unified credentials registry.
pub fn load_ssh_credential(
    data_dir: &Path,
    credential_id: &str,
) -> Result<(String, Option<String>), RemoteError> {
    let list = credentials_registry::list_credentials(data_dir, None)
        .map_err(|e| RemoteError::new("credential_unavailable", e.to_string()))?;
    let entry = list
        .credentials
        .into_iter()
        .find(|e| e.id == credential_id.trim())
        .ok_or_else(|| {
            RemoteError::new(
                "credential_unavailable",
                format!("credential '{credential_id}' not found"),
            )
        })?;
    if entry.kind != credentials_registry::CredentialKind::SshKey {
        return Err(RemoteError::new(
            "credential_unavailable",
            format!("credential '{credential_id}' is not an SSH key"),
        ));
    }
    let slot = entry.secret_refs.get("private_key").ok_or_else(|| {
        RemoteError::new("credential_unavailable", "SSH private key slot is missing")
    })?;
    let key = lookup_multiline_secret(Some(data_dir), slot).ok_or_else(|| {
        RemoteError::new(
            "credential_unavailable",
            "SSH private key is not available from the secret store",
        )
    })?;
    let passphrase = entry
        .secret_refs
        .get("passphrase")
        .and_then(|slot| lookup_multiline_secret(Some(data_dir), slot));
    Ok((key, passphrase))
}

// ---------------------------------------------------------------------------
// Remote check orchestration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub struct RemoteCheckRequest {
    pub ssh: Option<SshTarget>,
    pub saved_host_id: Option<String>,
    pub credential_id: Option<String>,
    pub identity_file: Option<PathBuf>,
    pub remote_cache_dir: Option<String>,
    pub remote_data_dir: Option<String>,
    /// getter CLI arguments to run remotely (without `--data-dir`). Defaults to `["app", "list"]`.
    pub args: Vec<String>,
    pub ephemeral: bool,
    pub local_binary: Option<PathBuf>,
    pub binary_dir: Option<PathBuf>,
    /// Optional custom remote shell command argv (e.g. `["et", "user@host", "--"]`).
    /// When set, it replaces `ssh` and host/port/user are not used.
    pub shell_command: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RemoteCheckResult {
    pub platform: RemotePlatform,
    pub binary_source: BinarySource,
    pub staged_path: String,
    pub reused_staged: bool,
    pub remote_exit_code: Option<i32>,
    /// Parsed getter JSON envelope from remote stdout.
    pub output: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stderr: Option<String>,
}

const UNAME_PROBE: &str = "uname -s && uname -m";
const CMD_PROBE: &str = "echo %OS%& echo %PROCESSOR_ARCHITECTURE%& echo %PROCESSOR_ARCHITEW6432%";
const PS_PROBE: &str = "powershell -NoProfile -NonInteractive -Command \"Write-Output $env:OS; Write-Output $env:PROCESSOR_ARCHITECTURE; Write-Output $env:PROCESSOR_ARCHITEW6432\"";
const PS_DIRECT_PROBE: &str = "Write-Output $env:OS; Write-Output $env:PROCESSOR_ARCHITECTURE; Write-Output $env:PROCESSOR_ARCHITEW6432";

/// Detects the remote OS, architecture, and shell family.
pub fn detect_remote_platform(
    transport: &dyn RemoteTransport,
) -> Result<RemotePlatform, RemoteError> {
    let uname = transport.exec(UNAME_PROBE, None)?;
    if uname.success() {
        if let Some(target) = parse_uname_output(&uname.stdout_text()) {
            // POSIX shell, including Git Bash / MSYS on Windows.
            return Ok(RemotePlatform {
                target,
                shell: RemoteShell::Posix,
            });
        }
    }
    let cmd = transport.exec(CMD_PROBE, None)?;
    if let Some(target) = parse_windows_probe_output(&cmd.stdout_text()) {
        return Ok(RemotePlatform {
            target,
            shell: RemoteShell::PowershellViaCmd,
        });
    }
    for probe in [PS_DIRECT_PROBE, PS_PROBE] {
        let ps = transport.exec(probe, None)?;
        if let Some(target) = parse_windows_probe_output(&ps.stdout_text()) {
            return Ok(RemotePlatform {
                target,
                shell: RemoteShell::Powershell,
            });
        }
    }
    Err(RemoteError::new(
        "unsupported_remote",
        "could not detect the remote operating system and architecture",
    )
    .with_detail(format!(
        "uname: {} | windows probe: {}",
        uname.stdout_text().trim(),
        cmd.stdout_text().trim()
    )))
}

fn probe_env_command(platform: RemotePlatform) -> &'static str {
    match (platform.target.os, platform.shell) {
        (RemoteOs::Windows, RemoteShell::PowershellViaCmd) => "Write-Output $env:LOCALAPPDATA",
        (RemoteOs::Windows, RemoteShell::Powershell) => "Write-Output $env:LOCALAPPDATA",
        (RemoteOs::Windows, RemoteShell::Posix) => {
            "printf '%s\\n' \"$LOCALAPPDATA\"; printf '%s\\n' \"$HOME\""
        }
        _ => "printf '%s\\n' \"$HOME\"; printf '%s\\n' \"${XDG_CACHE_HOME:-}\"",
    }
}

fn uses_backslash(platform: RemotePlatform) -> bool {
    platform.target.os == RemoteOs::Windows && platform.shell != RemoteShell::Posix
}

/// Resolves the remote `upa/getter` cache root.
pub fn resolve_remote_cache_root(
    transport: &dyn RemoteTransport,
    platform: RemotePlatform,
    custom: Option<&str>,
) -> Result<String, RemoteError> {
    if let Some(custom) = custom.map(str::trim).filter(|c| !c.is_empty()) {
        reject_control(custom, "remote cache path")?;
        return Ok(custom.trim_end_matches(['/', '\\']).to_owned());
    }
    let out = transport.exec(probe_env_command(platform), None)?;
    let lines: Vec<String> = out
        .stdout_text()
        .lines()
        .map(|l| l.trim().to_owned())
        .collect();
    let mut env = CacheEnv::default();
    match (platform.target.os, platform.shell) {
        (RemoteOs::Windows, RemoteShell::Posix) => {
            let local = lines.first().cloned().unwrap_or_default();
            if !local.is_empty() {
                // Git Bash may report C:\Users\me\AppData\Local; normalize slashes.
                env.local_app_data = Some(local.replace('\\', "/"));
            } else if let Some(home) = lines.get(1).filter(|h| !h.is_empty()) {
                env.local_app_data = Some(join_path(home, &["AppData", "Local"], false));
            }
        }
        (RemoteOs::Windows, _) => {
            env.local_app_data = lines
                .first()
                .cloned()
                .filter(|s| !s.is_empty() && !s.contains('%') && !s.starts_with('$'));
        }
        _ => {
            env.home = lines.first().cloned();
            env.xdg_cache_home = lines.get(1).cloned();
        }
    }
    let base = platform_cache_base(platform.target.os, &env)?;
    Ok(join_path(
        &base,
        &["upa", "getter"],
        uses_backslash(platform),
    ))
}

fn join_remote(platform: RemotePlatform, base: &str, parts: &[&str]) -> String {
    join_path(base, parts, uses_backslash(platform))
}

fn remote_hash_command(platform: RemotePlatform, path: &str) -> Result<String, RemoteError> {
    let q = quote_remote_word(platform.shell, path)?;
    Ok(match (platform.target.os, platform.shell) {
        (_, RemoteShell::Powershell | RemoteShell::PowershellViaCmd) => {
            format!("(Get-FileHash -Algorithm SHA256 -LiteralPath {q}).Hash")
        }
        (RemoteOs::Macos, _) => format!("shasum -a 256 {q}"),
        (RemoteOs::Freebsd, _) => format!("sha256 -q {q}"),
        _ => format!("sha256sum {q} || shasum -a 256 {q}"),
    })
}

/// Extracts a SHA-256 hex digest from sha256sum/shasum/sha256/certutil/Get-FileHash output.
pub fn parse_hash_output(stdout: &str) -> Option<String> {
    for line in stdout.lines() {
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.len() == 64 && compact.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(compact.to_ascii_lowercase());
        }
        if let Some(first) = line.split_whitespace().next() {
            if first.len() == 64 && first.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Some(first.to_ascii_lowercase());
            }
        }
    }
    None
}

fn finalize_command(
    platform: RemotePlatform,
    tmp: &str,
    dest: &str,
    unix_mode: bool,
) -> Result<String, RemoteError> {
    let t = quote_remote_word(platform.shell, tmp)?;
    let d = quote_remote_word(platform.shell, dest)?;
    Ok(match platform.shell {
        RemoteShell::Posix => {
            if unix_mode {
                format!("chmod 700 {t} && mv -f {t} {d}")
            } else {
                format!("mv -f {t} {d}")
            }
        }
        RemoteShell::Powershell | RemoteShell::PowershellViaCmd => {
            format!("Move-Item -Force -LiteralPath {t} -Destination {d}")
        }
    })
}

fn remove_command(platform: RemotePlatform, path: &str) -> Result<String, RemoteError> {
    let q = quote_remote_word(platform.shell, path)?;
    Ok(match platform.shell {
        RemoteShell::Posix => format!("rm -f {q}"),
        RemoteShell::Powershell | RemoteShell::PowershellViaCmd => {
            format!("Remove-Item -Force -LiteralPath {q}")
        }
    })
}

fn mkdir_command(platform: RemotePlatform, dir: &str) -> Result<String, RemoteError> {
    let q = quote_remote_word(platform.shell, dir)?;
    Ok(match platform.shell {
        RemoteShell::Posix => format!("mkdir -p {q}"),
        RemoteShell::Powershell | RemoteShell::PowershellViaCmd => {
            format!("New-Item -ItemType Directory -Force -Path {q} | Out-Null")
        }
    })
}

/// Encodes a PowerShell script for `powershell -EncodedCommand` (UTF-16LE, base64).
pub fn powershell_encoded_command(script: &str) -> String {
    use base64::Engine;
    let utf16: Vec<u8> = script
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    let encoded = base64::engine::general_purpose::STANDARD.encode(utf16);
    format!("powershell -NoProfile -NonInteractive -EncodedCommand {encoded}")
}

/// Adapts commands to the detected remote shell after platform detection.
struct ShellTransport<'a> {
    inner: &'a dyn RemoteTransport,
    shell: RemoteShell,
}

impl RemoteTransport for ShellTransport<'_> {
    fn exec(&self, command: &str, stdin: Option<&[u8]>) -> Result<ExecOutput, RemoteError> {
        if self.shell == RemoteShell::PowershellViaCmd {
            let wrapped = powershell_encoded_command(command);
            self.inner.exec(&wrapped, stdin)
        } else {
            self.inner.exec(command, stdin)
        }
    }
}

/// Command that receives `bytes` on stdin and writes them to `remote_path`.
pub fn stdin_receive_command(
    platform: RemotePlatform,
    remote_path: &str,
) -> Result<String, RemoteError> {
    let q = quote_remote_word(platform.shell, remote_path)?;
    Ok(match platform.shell {
        RemoteShell::Posix => format!("cat > {q}"),
        RemoteShell::Powershell | RemoteShell::PowershellViaCmd => format!(
            "$in = [Console]::OpenStandardInput(); $fs = [System.IO.File]::Open({q}, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write); try {{ $in.CopyTo($fs) }} finally {{ $fs.Dispose() }}"
        ),
    })
}

/// Builds the remote getter invocation.
pub fn build_remote_getter_command(
    platform: RemotePlatform,
    binary: &str,
    data_dir: &str,
    args: &[String],
) -> Result<String, RemoteError> {
    let mut words = vec![
        binary.to_owned(),
        "--data-dir".to_owned(),
        data_dir.to_owned(),
        "--json".to_owned(),
    ];
    if args.is_empty() {
        words.extend(["app".to_owned(), "list".to_owned()]);
    } else {
        words.extend(args.iter().cloned());
    }
    join_remote_words(platform.shell, &words)
}

/// Runs a remote update check over `transport`.
pub fn run_remote_check_with_transport(
    transport: &dyn RemoteTransport,
    request: &RemoteCheckRequest,
    local_cache: &Path,
    fetcher: &dyn ReleaseFetcher,
) -> Result<RemoteCheckResult, RemoteError> {
    let platform = detect_remote_platform(transport)?;
    let shell_transport = ShellTransport {
        inner: transport,
        shell: platform.shell,
    };
    let transport: &dyn RemoteTransport = &shell_transport;
    let cache_root =
        resolve_remote_cache_root(transport, platform, request.remote_cache_dir.as_deref())?;
    let version = GETTER_VERSION;
    let stage_dir = join_remote(platform, &cache_root, &[version, &platform.target.label()]);
    let staged = join_remote(platform, &stage_dir, &[platform.target.binary_name()]);
    let remote_data_dir = match request
        .remote_data_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(dir) => dir.to_owned(),
        None => join_remote(platform, &cache_root, &["data"]),
    };

    let binary_dir = request
        .binary_dir
        .clone()
        .or_else(|| std::env::var_os("GETTER_REMOTE_BINARIES").map(PathBuf::from));
    let release_base =
        std::env::var("GETTER_RELEASE_BASE_URL").unwrap_or_else(|_| RELEASE_BASE.to_owned());
    let binary = resolve_binary(
        platform.target,
        local_target(),
        request.local_binary.as_deref(),
        binary_dir.as_deref(),
        local_cache,
        version,
        &release_base,
        fetcher,
    )?;

    let hash_cmd = remote_hash_command(platform, &staged)?;
    let existing = transport.exec(&hash_cmd, None)?;
    let reused = existing.success()
        && parse_hash_output(&existing.stdout_text()).as_deref() == Some(binary.sha256.as_str());

    if !reused {
        let made = transport.exec(&mkdir_command(platform, &stage_dir)?, None)?;
        if !made.success() {
            return Err(RemoteError::new(
                "staging_failed",
                "cannot create the remote cache directory",
            )
            .with_detail(made.stderr.trim().to_owned()));
        }
        let tmp = format!("{staged}.upload-{}", std::process::id());
        let receive = stdin_receive_command(platform, &tmp)?;
        let uploaded = transport.exec(&receive, Some(&binary.bytes))?;
        if !uploaded.success() {
            return Err(RemoteError::new(
                "staging_failed",
                "failed to upload getter to the remote host",
            )
            .with_detail(uploaded.stderr.trim().to_owned()));
        }
        let finalize = finalize_command(platform, &tmp, &staged, platform.target.os.is_unix())?;
        let done = transport.exec(&finalize, None)?;
        if !done.success() {
            return Err(RemoteError::new(
                "staging_failed",
                "cannot install the remote getter binary",
            )
            .with_detail(done.stderr.trim().to_owned()));
        }
        let verify = transport.exec(&hash_cmd, None)?;
        match parse_hash_output(&verify.stdout_text()) {
            Some(hash) if hash == binary.sha256 => {}
            Some(hash) => {
                return Err(RemoteError::new(
                    "checksum_mismatch",
                    "staged remote getter binary failed SHA-256 verification",
                )
                .with_detail(format!("expected {}, got {hash}", binary.sha256)));
            }
            None => {
                return Err(RemoteError::new(
                    "staging_failed",
                    "could not verify the staged remote getter binary",
                )
                .with_detail(verify.stderr.trim().to_owned()));
            }
        }
    }

    let _ = transport.exec(&mkdir_command(platform, &remote_data_dir)?, None)?;
    let init =
        build_remote_getter_command(platform, &staged, &remote_data_dir, &["init".to_owned()])?;
    let _ = transport.exec(&init, None)?;

    let command = build_remote_getter_command(platform, &staged, &remote_data_dir, &request.args)?;
    let run = transport.exec(&command, None)?;

    if request.ephemeral {
        if let Ok(rm) = remove_command(platform, &staged) {
            let _ = transport.exec(&rm, None);
        }
    }

    let stdout = run.stdout_text();
    let output: Value = serde_json::from_str(stdout.trim()).map_err(|_| {
        RemoteError::new(
            "remote_execution_failed",
            "remote getter did not return JSON on stdout",
        )
        .with_detail(format!(
            "exit {:?}: {} {}",
            run.status,
            stdout.trim(),
            run.stderr.trim()
        ))
    })?;

    Ok(RemoteCheckResult {
        platform,
        binary_source: binary.source,
        staged_path: staged,
        reused_staged: reused,
        remote_exit_code: run.status,
        output,
        stderr: Some(run.stderr.trim().to_owned()).filter(|s| !s.is_empty()),
    })
}

fn find_local_getter() -> Option<PathBuf> {
    let names = ["getter", "getter-cli", "getter.exe", "getter-cli.exe"];
    if let Ok(exe) = std::env::current_exe() {
        let stem = exe.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        if stem == "getter" || stem == "getter-cli" {
            return Some(exe);
        }
        if let Some(dir) = exe.parent() {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

/// Resolves saved host defaults and runs the check over SSH.
pub fn run_remote_check(
    data_dir: &Path,
    mut request: RemoteCheckRequest,
) -> Result<RemoteCheckResult, RemoteError> {
    if let Some(id) = request.saved_host_id.clone() {
        let saved = list_remote_hosts(data_dir)?
            .into_iter()
            .find(|h| h.id == id)
            .ok_or_else(|| {
                RemoteError::new("invalid_request", format!("remote host '{id}' not found"))
            })?;
        if request.ssh.is_none() {
            request.ssh = Some(SshTarget {
                host: saved.host,
                port: saved.port,
                user: saved.user,
            });
        }
        if request.credential_id.is_none() {
            request.credential_id = saved.credential_id;
        }
        if request.remote_cache_dir.is_none() {
            request.remote_cache_dir = saved.remote_cache_dir;
        }
        if request.remote_data_dir.is_none() {
            request.remote_data_dir = saved.remote_data_dir;
        }
        if request.shell_command.is_none() {
            request.shell_command = saved.shell_command;
        }
    }
    if let Some(argv) = request.shell_command.clone().filter(|a| !a.is_empty()) {
        let transport = CustomCommandTransport::new(argv)?;
        if request.local_binary.is_none() {
            request.local_binary = find_local_getter();
        }
        let cache = local_upa_cache_dir()?;
        return run_remote_check_with_transport(&transport, &request, &cache, &HttpReleaseFetcher);
    }
    let ssh = request
        .ssh
        .clone()
        .ok_or_else(|| RemoteError::new("invalid_request", "host or saved host id is required"))?;

    let mut key: Option<(String, Option<String>)> = None;
    if let Some(id) = request
        .credential_id
        .as_deref()
        .filter(|s| !s.trim().is_empty())
    {
        key = Some(load_ssh_credential(data_dir, id)?);
    } else if let Some(path) = &request.identity_file {
        let text = fs::read_to_string(path).map_err(|e| {
            RemoteError::new(
                "credential_unavailable",
                format!("cannot read identity file: {e}"),
            )
        })?;
        key = Some((text, None));
    }
    let transport = SshTransport::new(
        ssh,
        key.as_ref().map(|k| k.0.as_str()),
        key.as_ref().and_then(|k| k.1.as_deref()),
    )?;
    if request.local_binary.is_none() {
        request.local_binary = find_local_getter();
    }
    let cache = local_upa_cache_dir()?;
    run_remote_check_with_transport(&transport, &request, &cache, &HttpReleaseFetcher)
}

// ---------------------------------------------------------------------------
// JSON-RPC
// ---------------------------------------------------------------------------

fn rpc_result(id: Option<Value>, result: Value) -> String {
    json!({ "jsonrpc": "2.0", "id": id.unwrap_or(Value::Null), "result": result }).to_string()
}

fn rpc_error(id: Option<Value>, code: i64, message: &str, data: Option<Value>) -> String {
    let mut error = json!({ "code": code, "message": message });
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({ "jsonrpc": "2.0", "id": id.unwrap_or(Value::Null), "error": error }).to_string()
}

fn opt_string(params: &Value, key: &str) -> Option<String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub fn request_from_params(params: &Value) -> RemoteCheckRequest {
    let ssh = opt_string(params, "host").map(|host| SshTarget {
        host,
        port: params
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok()),
        user: opt_string(params, "user"),
    });
    RemoteCheckRequest {
        ssh,
        saved_host_id: opt_string(params, "host_id"),
        credential_id: opt_string(params, "credential_id"),
        identity_file: opt_string(params, "identity_file").map(PathBuf::from),
        remote_cache_dir: opt_string(params, "remote_cache_dir"),
        remote_data_dir: opt_string(params, "remote_data_dir"),
        args: params
            .get("args")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default(),
        ephemeral: params
            .get("ephemeral")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        local_binary: opt_string(params, "local_binary").map(PathBuf::from),
        binary_dir: opt_string(params, "binary_dir").map(PathBuf::from),
        shell_command: match params.get("shell_command") {
            Some(Value::Array(items)) => {
                let argv: Vec<String> = items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect();
                (!argv.is_empty()).then_some(argv)
            }
            Some(Value::String(line)) if !line.trim().is_empty() => split_command_line(line).ok(),
            _ => None,
        },
    }
}

/// Dispatches `remote.*` JSON-RPC requests.
pub fn handle_json_rpc_at(data_dir: &Path, request: &str) -> String {
    let Ok(req) = serde_json::from_str::<Value>(request) else {
        return rpc_error(None, -32700, "invalid JSON-RPC request", None);
    };
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
    let fail = |id: Option<Value>, err: RemoteError| {
        let data = serde_json::to_value(&err).ok();
        rpc_error(id, -32050, &err.to_string(), data)
    };
    match method {
        "remote.hosts.list" => match list_remote_hosts(data_dir) {
            Ok(hosts) => rpc_result(id, json!({ "hosts": hosts })),
            Err(err) => fail(id, err),
        },
        "remote.hosts.upsert" => {
            let source = params
                .get("host_entry")
                .cloned()
                .unwrap_or_else(|| params.clone());
            match serde_json::from_value::<RemoteHost>(source) {
                Ok(host) => match upsert_remote_host(data_dir, host) {
                    Ok(saved) => rpc_result(id, json!({ "host": saved })),
                    Err(err) => fail(id, err),
                },
                Err(err) => fail(
                    id,
                    RemoteError::new("invalid_request", format!("invalid host: {err}")),
                ),
            }
        }
        "remote.hosts.delete" => {
            let host_id = opt_string(&params, "id").unwrap_or_default();
            match delete_remote_host(data_dir, &host_id) {
                Ok(removed) => rpc_result(id, json!({ "removed": removed })),
                Err(err) => fail(id, err),
            }
        }
        "remote.ssh.check" => {
            let request = request_from_params(&params);
            match run_remote_check(data_dir, request) {
                Ok(result) => rpc_result(id, serde_json::to_value(result).unwrap_or(Value::Null)),
                Err(err) => fail(id, err),
            }
        }
        _ => rpc_error(id, -32601, &format!("method not found: {method}"), None),
    }
}
