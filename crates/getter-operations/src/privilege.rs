//! Structured, rootless-first privilege escalation for system package managers.
//!
//! Policy:
//! - Database reads and version checks NEVER escalate privileges.
//! - Install/upgrade operations ALWAYS attempt unprivileged execution first.
//! - Only when unprivileged execution fails with a permission error does this
//!   module retry using a standard privilege-escalation binary discovered via
//!   `which` (Polkit `pkexec`, OpenBSD/FreeBSD/Linux `doas`, or `sudo`).
//! - Commands are NEVER built by concatenating shell strings; every program and
//!   argument is passed as an explicit argv element to `std::process::Command`.

use serde::{Deserialize, Serialize};
use std::process::{Command, Stdio};

/// Structured command specification using discrete argv elements (no shell).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
}

impl CommandSpec {
    pub fn new(
        program: impl Into<String>,
        args: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            program: program.into(),
            args: args.into_iter().map(Into::into).collect(),
        }
    }
}

/// Supported standard Unix privilege-escalation mechanisms.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivilegeEscalator {
    /// No escalation (direct unprivileged execution).
    None,
    /// Polkit / XDG desktop portal authentication agent (`pkexec`).
    Pkexec,
    /// Standard `doas` (FreeBSD, Alpine, Void, Gentoo, OpenBSD).
    Doas,
    /// Standard `sudo`.
    Sudo,
}

impl PrivilegeEscalator {
    /// Returns the executable name for this escalator, or `None` for unprivileged.
    pub fn binary_name(self) -> Option<&'static str> {
        match self {
            Self::None => None,
            Self::Pkexec => Some("pkexec"),
            Self::Doas => Some("doas"),
            Self::Sudo => Some("sudo"),
        }
    }
}

/// Result of executing a structured package-manager command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandExecutionResult {
    pub ok: bool,
    pub exit_code: Option<i32>,
    pub escalated_with: PrivilegeEscalator,
    pub executed_command: CommandSpec,
    pub stdout: String,
    pub stderr: String,
}

/// Wraps a structured `CommandSpec` with a privilege escalator using explicit
/// argv elements (never shell string interpolation).
pub fn wrap_with_escalator(spec: &CommandSpec, escalator: PrivilegeEscalator) -> CommandSpec {
    match escalator {
        PrivilegeEscalator::None => spec.clone(),
        PrivilegeEscalator::Pkexec => {
            let mut args = Vec::with_capacity(spec.args.len() + 1);
            args.push(spec.program.clone());
            args.extend(spec.args.iter().cloned());
            CommandSpec {
                program: "pkexec".to_owned(),
                args,
            }
        }
        PrivilegeEscalator::Doas => {
            let mut args = Vec::with_capacity(spec.args.len() + 2);
            args.push("--".to_owned());
            args.push(spec.program.clone());
            args.extend(spec.args.iter().cloned());
            CommandSpec {
                program: "doas".to_owned(),
                args,
            }
        }
        PrivilegeEscalator::Sudo => {
            let mut args = Vec::with_capacity(spec.args.len() + 2);
            args.push("--".to_owned());
            args.push(spec.program.clone());
            args.extend(spec.args.iter().cloned());
            CommandSpec {
                program: "sudo".to_owned(),
                args,
            }
        }
    }
}

/// Detects available standard Unix privilege escalators in preference order:
/// 1. `pkexec` (Polkit / desktop portal prompt)
/// 2. `doas`
/// 3. `sudo`
pub fn detect_available_escalators() -> Vec<PrivilegeEscalator> {
    let candidates = [
        PrivilegeEscalator::Pkexec,
        PrivilegeEscalator::Doas,
        PrivilegeEscalator::Sudo,
    ];
    candidates
        .into_iter()
        .filter(|esc| {
            esc.binary_name()
                .is_some_and(|bin| which::which(bin).is_ok())
        })
        .collect()
}

/// Returns `true` if a command failure looks like a privilege / permission error
/// where retrying with a privilege escalator makes sense.
pub fn is_permission_denied_output(exit_code: Option<i32>, stderr: &str, stdout: &str) -> bool {
    if exit_code == Some(0) {
        return false;
    }
    let combined = format!(
        "{}\n{}",
        stderr.to_ascii_lowercase(),
        stdout.to_ascii_lowercase()
    );
    const MARKERS: &[&str] = &[
        "permission denied",
        "operation not permitted",
        "are you root",
        "must be root",
        "need to be root",
        "requires root",
        "superuser privileges",
        "root privileges",
        "could not open lock file",
        "unable to acquire the dpkg frontend lock",
        "unable to lock database",
        "you cannot perform this operation unless you are root",
        "this command has to be run with superuser privileges",
        "insufficient privileges",
        "access denied",
        "eacces",
        "eperm",
    ];
    MARKERS.iter().any(|m| combined.contains(m))
}

fn execute_spec(
    spec: &CommandSpec,
    escalator: PrivilegeEscalator,
) -> Result<CommandExecutionResult, String> {
    let wrapped = wrap_with_escalator(spec, escalator);
    let output = Command::new(&wrapped.program)
        .args(&wrapped.args)
        .stdin(Stdio::null())
        .output()
        .map_err(|err| format!("failed to spawn '{}': {err}", wrapped.program))?;
    Ok(CommandExecutionResult {
        ok: output.status.success(),
        exit_code: output.status.code(),
        escalated_with: escalator,
        executed_command: wrapped,
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

/// Executes a command through the shared cross-platform privilege module.
pub fn run_rootless_then_escalate(
    spec: &CommandSpec,
    allow_escalation: bool,
) -> Result<CommandExecutionResult, String> {
    use crate::privilege_escalation as shared;
    if !allow_escalation {
        return execute_spec(spec, PrivilegeEscalator::None);
    }
    let command = shared::CommandSpec::new(spec.program.clone(), spec.args.clone());
    let out = shared::run_with_escalation(&command).map_err(|e| e.to_string())?;
    let escalated_with = match out.method {
        shared::PrivilegeMethod::Direct | shared::PrivilegeMethod::WindowsUac => {
            PrivilegeEscalator::None
        }
        shared::PrivilegeMethod::PolkitPkexec | shared::PrivilegeMethod::FlatpakHostPolkit => {
            PrivilegeEscalator::Pkexec
        }
        shared::PrivilegeMethod::Doas | shared::PrivilegeMethod::FlatpakHostDoas => {
            PrivilegeEscalator::Doas
        }
        shared::PrivilegeMethod::Sudo | shared::PrivilegeMethod::FlatpakHostSudo => {
            PrivilegeEscalator::Sudo
        }
    };
    Ok(CommandExecutionResult {
        ok: out.status == 0,
        exit_code: Some(out.status),
        escalated_with,
        executed_command: wrap_with_escalator(spec, escalated_with),
        stdout: out.stdout,
        stderr: out.stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wraps_commands_as_structured_argv_never_shell_strings() {
        let base = CommandSpec::new("apt-get", ["install", "-y", "--", "ripgrep"]);

        let pk = wrap_with_escalator(&base, PrivilegeEscalator::Pkexec);
        assert_eq!(pk.program, "pkexec");
        assert_eq!(pk.args, vec!["apt-get", "install", "-y", "--", "ripgrep"]);

        let doas = wrap_with_escalator(&base, PrivilegeEscalator::Doas);
        assert_eq!(doas.program, "doas");
        assert_eq!(
            doas.args,
            vec!["--", "apt-get", "install", "-y", "--", "ripgrep"]
        );

        let sudo = wrap_with_escalator(&base, PrivilegeEscalator::Sudo);
        assert_eq!(sudo.program, "sudo");
        assert_eq!(
            sudo.args,
            vec!["--", "apt-get", "install", "-y", "--", "ripgrep"]
        );
    }

    #[test]
    fn detects_permission_denied_signals_accurately() {
        assert!(is_permission_denied_output(
            Some(100),
            "E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)",
            ""
        ));
        assert!(is_permission_denied_output(
            Some(1),
            "error: you cannot perform this operation unless you are root.",
            ""
        ));
        assert!(!is_permission_denied_output(
            Some(0),
            "Permission denied (harmless log)",
            ""
        ));
        assert!(!is_permission_denied_output(
            Some(1),
            "E: Unable to locate package nonexistent",
            ""
        ));
    }
}
