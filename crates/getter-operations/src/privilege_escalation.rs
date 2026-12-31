//! Standard cross-platform privilege escalation with rootless-first execution.
//!
//! Design principles:
//! - Never concatenate shell strings (no `sh -c`, no `cmd /c`, no `format!("sudo {}")`).
//! - Always attempt unprivileged (direct) execution first.
//! - Escalate only when unprivileged execution fails due to insufficient permissions
//!   (`EACCES`/`EPERM`, Windows `ERROR_ACCESS_DENIED`/`ERROR_ELEVATION_REQUIRED`, or
//!   permission-denied exit diagnostics).
//! - Use standard OS elevation mechanisms via structured argv vectors or typed OS APIs:
//!   - Linux / FreeBSD: Polkit (`pkexec`), `doas`, `sudo` (and `flatpak-spawn --host`
//!     when running inside a Flatpak sandbox).
//!   - macOS: `sudo` (with `-A` when `SUDO_ASKPASS` is configured) or `doas`.
//!   - Windows: Win32 `ShellExecuteExW` with the standard `"runas"` UAC verb.

use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum bytes captured per stream (stdout/stderr) to keep memory bounded.
const MAX_CAPTURE_BYTES: usize = 64 * 1024;

/// Supported operating-system families for elevator priority selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetPlatform {
    Linux,
    FreeBsd,
    MacOs,
    Windows,
    Other,
}

impl TargetPlatform {
    /// Returns the compile-time host platform.
    pub const fn current() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self::Linux
        }
        #[cfg(target_os = "freebsd")]
        {
            Self::FreeBsd
        }
        #[cfg(target_os = "macos")]
        {
            Self::MacOs
        }
        #[cfg(target_os = "windows")]
        {
            Self::Windows
        }
        #[cfg(not(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "macos",
            target_os = "windows"
        )))]
        {
            Self::Other
        }
    }
}

/// Concrete execution/elevation method used for a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeMethod {
    /// Unprivileged direct execution (no elevator).
    Direct,
    /// Polkit `pkexec <program> <args...>`.
    PolkitPkexec,
    /// OpenBSD/Linux/FreeBSD `doas -- <program> <args...>`.
    Doas,
    /// Standard `sudo [-- | -A --] <program> <args...>`.
    Sudo,
    /// Flatpak host bridge + Polkit (`flatpak-spawn --host pkexec ...`).
    FlatpakHostPolkit,
    /// Flatpak host bridge + doas (`flatpak-spawn --host doas -- ...`).
    FlatpakHostDoas,
    /// Flatpak host bridge + sudo (`flatpak-spawn --host sudo -- ...`).
    FlatpakHostSudo,
    /// Windows UAC via Win32 `ShellExecuteExW` `"runas"` verb.
    WindowsUac,
}

impl PrivilegeMethod {
    /// Returns true if this method requests elevated privileges.
    pub const fn is_elevated(self) -> bool {
        !matches!(self, Self::Direct)
    }

    /// Binary name probed on `PATH` for CLI-based elevators.
    pub const fn probe_binary(self) -> Option<&'static str> {
        match self {
            Self::Direct | Self::WindowsUac => None,
            Self::PolkitPkexec => Some("pkexec"),
            Self::Doas => Some("doas"),
            Self::Sudo => Some("sudo"),
            Self::FlatpakHostPolkit | Self::FlatpakHostDoas | Self::FlatpakHostSudo => {
                Some("flatpak-spawn")
            }
        }
    }
}

/// Structured command specification with strictly typed argv (zero shell interpolation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub program: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
}

impl CommandSpec {
    pub fn new(
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
            cwd: None,
            env: BTreeMap::new(),
        }
    }

    pub fn with_cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.insert(key.into(), value.into());
        self
    }
}

/// Raw output of a single process invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessOutput {
    pub status: i32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Output of a rootless-first / escalated command execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscalatedOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
    pub method: PrivilegeMethod,
    pub escalated: bool,
}

/// Structured errors from privilege escalation.
#[derive(Debug, Error)]
pub enum EscalationError {
    #[error("invalid command specification: {0}")]
    InvalidCommand(String),
    #[error("I/O error executing '{program}': {source}")]
    Io {
        program: String,
        #[source]
        source: std::io::Error,
    },
    #[error("command requires elevated privileges, but no standard elevator ({tried}) is available on this system")]
    NoElevatorAvailable { tried: String },
    #[error("privilege escalation was cancelled by the user")]
    UserCancelled,
    #[error("Windows UAC elevation failed with Win32 error code {code}: {message}")]
    WindowsUacFailed { code: u32, message: String },
}

/// Abstraction for probing available privilege elevators (mockable in tests).
pub trait ElevatorProbe {
    fn platform(&self) -> TargetPlatform;
    fn inside_flatpak(&self) -> bool;
    fn has_sudo_askpass(&self) -> bool;
    fn find_binary(&self, name: &str) -> Option<PathBuf>;
}

/// Default host probe using `which` and environment inspection.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemElevatorProbe;

impl ElevatorProbe for SystemElevatorProbe {
    fn platform(&self) -> TargetPlatform {
        TargetPlatform::current()
    }

    fn inside_flatpak(&self) -> bool {
        std::env::var_os("FLATPAK_ID").is_some() || Path::new("/.flatpak-info").exists()
    }

    fn has_sudo_askpass(&self) -> bool {
        std::env::var_os("SUDO_ASKPASS").is_some_and(|v| !v.is_empty())
    }

    fn find_binary(&self, name: &str) -> Option<PathBuf> {
        which::which(name).ok()
    }
}

/// Abstraction for executing commands (mockable in tests).
pub trait CommandExecutor {
    fn run_direct(&self, spec: &CommandSpec) -> Result<ProcessOutput, std::io::Error>;
    fn run_windows_uac(&self, spec: &CommandSpec) -> Result<ProcessOutput, EscalationError>;
}

/// Default OS process executor.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemCommandExecutor;

impl CommandExecutor for SystemCommandExecutor {
    fn run_direct(&self, spec: &CommandSpec) -> Result<ProcessOutput, std::io::Error> {
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(ref cwd) = spec.cwd {
            cmd.current_dir(cwd);
        }
        for (k, v) in &spec.env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn()?;
        let stdout_pipe = child
            .stdout
            .take()
            .ok_or_else(|| std::io::Error::other("failed to capture child stdout"))?;
        let stderr_pipe = child
            .stderr
            .take()
            .ok_or_else(|| std::io::Error::other("failed to capture child stderr"))?;
        let out_handle = std::thread::spawn(move || drain_bounded(stdout_pipe));
        let err_handle = std::thread::spawn(move || drain_bounded(stderr_pipe));
        let status = child.wait()?;
        let stdout = out_handle
            .join()
            .map_err(|_| std::io::Error::other("stdout reader panicked"))??;
        let stderr = err_handle
            .join()
            .map_err(|_| std::io::Error::other("stderr reader panicked"))??;
        Ok(ProcessOutput {
            status: status.code().unwrap_or(-1),
            stdout,
            stderr,
        })
    }

    fn run_windows_uac(&self, spec: &CommandSpec) -> Result<ProcessOutput, EscalationError> {
        run_windows_uac_impl(spec)
    }
}

fn drain_bounded(mut stream: impl Read) -> std::io::Result<Vec<u8>> {
    let mut captured = Vec::with_capacity(4096);
    let mut buf = [0_u8; 8192];
    loop {
        let n = stream.read(&mut buf)?;
        if n == 0 {
            return Ok(captured);
        }
        let remaining = MAX_CAPTURE_BYTES.saturating_sub(captured.len());
        if remaining > 0 {
            captured.extend_from_slice(&buf[..n.min(remaining)]);
        }
    }
}

/// Returns the ordered list of preferred privilege escalation methods for a platform.
pub fn elevator_priority(
    platform: TargetPlatform,
    inside_flatpak: bool,
) -> &'static [PrivilegeMethod] {
    match platform {
        TargetPlatform::Linux | TargetPlatform::FreeBsd => {
            if inside_flatpak {
                &[
                    PrivilegeMethod::FlatpakHostPolkit,
                    PrivilegeMethod::FlatpakHostDoas,
                    PrivilegeMethod::FlatpakHostSudo,
                    PrivilegeMethod::PolkitPkexec,
                    PrivilegeMethod::Doas,
                    PrivilegeMethod::Sudo,
                ]
            } else {
                &[
                    PrivilegeMethod::PolkitPkexec,
                    PrivilegeMethod::Doas,
                    PrivilegeMethod::Sudo,
                ]
            }
        }
        TargetPlatform::MacOs => &[PrivilegeMethod::Sudo, PrivilegeMethod::Doas],
        TargetPlatform::Windows => &[PrivilegeMethod::WindowsUac],
        TargetPlatform::Other => &[],
    }
}

/// Selects the first available privilege elevator for the current environment.
pub fn select_elevator(probe: &dyn ElevatorProbe) -> Option<(PrivilegeMethod, Option<PathBuf>)> {
    let methods = elevator_priority(probe.platform(), probe.inside_flatpak());
    for &method in methods {
        match method.probe_binary() {
            None => return Some((method, None)),
            Some(bin) => {
                if let Some(path) = probe.find_binary(bin) {
                    return Some((method, Some(path)));
                }
            }
        }
    }
    None
}

/// Builds a strictly structured `CommandSpec` wrapping `spec` with `method`.
///
/// Guarantees zero shell interpolation: `spec.program` and every element of
/// `spec.args` remain separate argv entries.
pub fn build_elevated_command(
    method: PrivilegeMethod,
    elevator_path: &Path,
    spec: &CommandSpec,
    use_sudo_askpass: bool,
) -> Result<CommandSpec, EscalationError> {
    if spec.program.trim().is_empty() {
        return Err(EscalationError::InvalidCommand(
            "program name cannot be empty".to_owned(),
        ));
    }
    let elevator_str = elevator_path.to_string_lossy().into_owned();
    let mut args = Vec::with_capacity(spec.args.len() + 5);
    match method {
        PrivilegeMethod::Direct => return Ok(spec.clone()),
        PrivilegeMethod::WindowsUac => {
            return Err(EscalationError::InvalidCommand(
                "WindowsUac uses ShellExecuteExW directly instead of a CLI wrapper".to_owned(),
            ));
        }
        PrivilegeMethod::PolkitPkexec => {
            args.push(spec.program.clone());
            args.extend(spec.args.iter().cloned());
        }
        PrivilegeMethod::Doas => {
            args.push("--".to_owned());
            args.push(spec.program.clone());
            args.extend(spec.args.iter().cloned());
        }
        PrivilegeMethod::Sudo => {
            if use_sudo_askpass {
                args.push("-A".to_owned());
            }
            args.push("--".to_owned());
            args.push(spec.program.clone());
            args.extend(spec.args.iter().cloned());
        }
        PrivilegeMethod::FlatpakHostPolkit => {
            args.push("--host".to_owned());
            args.push("pkexec".to_owned());
            args.push(spec.program.clone());
            args.extend(spec.args.iter().cloned());
        }
        PrivilegeMethod::FlatpakHostDoas => {
            args.push("--host".to_owned());
            args.push("doas".to_owned());
            args.push("--".to_owned());
            args.push(spec.program.clone());
            args.extend(spec.args.iter().cloned());
        }
        PrivilegeMethod::FlatpakHostSudo => {
            args.push("--host".to_owned());
            args.push("sudo".to_owned());
            if use_sudo_askpass {
                args.push("-A".to_owned());
            }
            args.push("--".to_owned());
            args.push(spec.program.clone());
            args.extend(spec.args.iter().cloned());
        }
    }
    Ok(CommandSpec {
        program: elevator_str,
        args,
        cwd: spec.cwd.clone(),
        env: spec.env.clone(),
    })
}

/// Returns true if an `std::io::Error` indicates missing privileges.
pub fn is_permission_denied_io(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::PermissionDenied {
        return true;
    }
    match err.raw_os_error() {
        // Unix EPERM (1), EACCES (13)
        #[cfg(unix)]
        Some(1 | 13) => true,
        // Windows ERROR_ACCESS_DENIED (5), ERROR_ELEVATION_REQUIRED (740)
        #[cfg(windows)]
        Some(5 | 740) => true,
        _ => false,
    }
}

/// Returns true if a non-zero process exit indicates insufficient privileges.
pub fn is_permission_denied_output(status: i32, stderr: &[u8], stdout: &[u8]) -> bool {
    if status == 0 {
        return false;
    }
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(stderr),
        String::from_utf8_lossy(stdout)
    )
    .to_ascii_lowercase();

    const PATTERNS: &[&str] = &[
        "permission denied",
        "access is denied",
        "access denied",
        "requires elevation",
        "requested operation requires elevation",
        "administrator privileges",
        "run as administrator",
        "elevated privileges",
        "must be run as root",
        "you need to be root",
        "need to be root",
        "are you root",
        "operation not permitted",
        "unable to acquire the dpkg frontend lock",
        "could not open lock file",
        "cannot open lock file",
        "you cannot perform this operation unless you are root",
        "insufficient permissions",
        "eacces",
        "eperm",
    ];
    PATTERNS.iter().any(|pat| combined.contains(pat))
}

/// Quotes a single argument according to the Microsoft C runtime `CommandLineToArgvW`
/// rules (used only for Win32 `ShellExecuteExW` `lpParameters`, never for `cmd /c`).
pub fn quote_windows_arg(arg: &str) -> String {
    if !arg.is_empty()
        && !arg
            .chars()
            .any(|c| matches!(c, ' ' | '\t' | '\n' | '\x0b' | '"'))
    {
        return arg.to_owned();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for ch in arg.chars() {
        match ch {
            '\\' => {
                backslashes += 1;
            }
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            other => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(other);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// Encodes a slice of arguments into a Win32 `lpParameters` string.
pub fn encode_windows_parameters(args: &[String]) -> String {
    args.iter()
        .map(|a| quote_windows_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Executes `spec` rootless-first, falling back to the platform's standard
/// privilege elevator only when unprivileged execution fails with permission denied.
pub fn run_with_escalation(spec: &CommandSpec) -> Result<EscalatedOutput, EscalationError> {
    run_with_escalation_using(spec, &SystemElevatorProbe, &SystemCommandExecutor)
}

/// Dependency-injected entry point for deterministic testing.
pub fn run_with_escalation_using(
    spec: &CommandSpec,
    probe: &dyn ElevatorProbe,
    executor: &dyn CommandExecutor,
) -> Result<EscalatedOutput, EscalationError> {
    if spec.program.trim().is_empty() {
        return Err(EscalationError::InvalidCommand(
            "program name cannot be empty".to_owned(),
        ));
    }

    // Step 1: always try unprivileged (direct) execution first.
    let needs_escalation = match executor.run_direct(spec) {
        Ok(out) => {
            if out.status == 0 || !is_permission_denied_output(out.status, &out.stderr, &out.stdout)
            {
                return Ok(EscalatedOutput {
                    status: out.status,
                    stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                    stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                    method: PrivilegeMethod::Direct,
                    escalated: false,
                });
            }
            true
        }
        Err(err) if is_permission_denied_io(&err) => true,
        Err(err) => {
            return Err(EscalationError::Io {
                program: spec.program.clone(),
                source: err,
            });
        }
    };

    debug_assert!(needs_escalation);

    // Step 2: select standard platform elevator.
    let Some((method, elevator_path)) = select_elevator(probe) else {
        let tried = elevator_priority(probe.platform(), probe.inside_flatpak())
            .iter()
            .map(|m| format!("{m:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(EscalationError::NoElevatorAvailable { tried });
    };

    // Step 3: invoke elevator via typed API or structured argv.
    let output = match method {
        PrivilegeMethod::WindowsUac => executor.run_windows_uac(spec)?,
        _ => {
            let path = elevator_path.ok_or_else(|| EscalationError::NoElevatorAvailable {
                tried: format!("{method:?}"),
            })?;
            let wrapped = build_elevated_command(method, &path, spec, probe.has_sudo_askpass())?;
            executor
                .run_direct(&wrapped)
                .map_err(|source| EscalationError::Io {
                    program: wrapped.program,
                    source,
                })?
        }
    };

    // Polkit returns 126 when the user dismisses the authentication dialog.
    if matches!(
        method,
        PrivilegeMethod::PolkitPkexec | PrivilegeMethod::FlatpakHostPolkit
    ) && output.status == 126
    {
        return Err(EscalationError::UserCancelled);
    }

    Ok(EscalatedOutput {
        status: output.status,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        method,
        escalated: true,
    })
}

#[cfg(target_os = "windows")]
fn run_windows_uac_impl(spec: &CommandSpec) -> Result<ProcessOutput, EscalationError> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_CANCELLED};
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, WaitForSingleObject, INFINITE,
    };
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    fn to_wide_null(s: &str) -> Vec<u16> {
        OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    let verb = to_wide_null("runas");
    let file = to_wide_null(&spec.program);
    let params_str = encode_windows_parameters(&spec.args);
    let params = to_wide_null(&params_str);
    let dir = spec
        .cwd
        .as_ref()
        .map(|p| to_wide_null(&p.to_string_lossy()));

    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = if params_str.is_empty() {
        std::ptr::null()
    } else {
        params.as_ptr()
    };
    info.lpDirectory = dir.as_ref().map_or(std::ptr::null(), |d| d.as_ptr());
    info.nShow = SW_SHOWNORMAL;

    let ok = unsafe { ShellExecuteExW(&mut info) };
    if ok == 0 {
        let code = unsafe { GetLastError() };
        if code == ERROR_CANCELLED {
            return Err(EscalationError::UserCancelled);
        }
        return Err(EscalationError::WindowsUacFailed {
            code,
            message: std::io::Error::from_raw_os_error(code as i32).to_string(),
        });
    }

    let mut exit_code: u32 = 0;
    if !info.hProcess.is_null() {
        unsafe {
            WaitForSingleObject(info.hProcess, INFINITE);
            GetExitCodeProcess(info.hProcess, &mut exit_code);
            CloseHandle(info.hProcess);
        }
    }

    Ok(ProcessOutput {
        status: exit_code as i32,
        stdout: Vec::new(),
        stderr: Vec::new(),
    })
}

#[cfg(not(target_os = "windows"))]
fn run_windows_uac_impl(_spec: &CommandSpec) -> Result<ProcessOutput, EscalationError> {
    Err(EscalationError::NoElevatorAvailable {
        tried: "WindowsUac (not running on Windows)".to_owned(),
    })
}
