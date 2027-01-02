//! `getter daemon`: the per-device getter daemon on local IPC.
//!
//! Run by hand, `getter daemon` stays in the foreground, logs to stderr and
//! runs until SIGTERM/SIGINT/Ctrl-C. The auto-spawn path starts
//! `getter daemon --detach --idle-exit`, which exits after an idle grace period
//! once no client is connected.
//!
//! One-shot CLI commands are forwarded to the daemon (`daemon.cli`) so a single
//! process owns the data directory.

use crate::{CliError, CliOutput, ExitCode};
use serde_json::{json, Value};
use std::cell::Cell;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

thread_local! {
    static IN_DAEMON: Cell<bool> = const { Cell::new(false) };
}

static CLI_CWD_LOCK: Mutex<()> = Mutex::new(());

pub fn run_daemon(
    data_dir: &Path,
    args: &[String],
    sink: &mut dyn Write,
) -> Result<Value, CliError> {
    let mut mode = "daemon".to_owned();
    let mut idle_exit = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--client-mode" => {
                mode = args
                    .get(index + 1)
                    .cloned()
                    .ok_or_else(|| CliError::Usage("--client-mode requires a value".to_owned()))?;
                index += 1;
            }
            "--detach" => {}
            "--idle-exit" => idle_exit = true,
            other => {
                return Err(CliError::Usage(format!(
                    "unsupported daemon option: {other}"
                )))
            }
        }
        index += 1;
    }
    getter_rpc::local_ipc::set_cli_handler(execute_cli_in_daemon);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| CliError::Runtime(e.to_string()))?;
    let endpoint = getter_rpc::local_ipc::endpoint_name(data_dir);
    let _ = writeln!(
        sink,
        "getter daemon listening on {endpoint} ({})",
        if idle_exit {
            "idle exit enabled"
        } else {
            "foreground, stops on SIGTERM/SIGINT"
        }
    );
    let _ = sink.flush();
    match runtime.block_on(getter_rpc::local_ipc::run_core(
        data_dir.to_path_buf(),
        &mode,
        idle_exit,
    )) {
        Ok(()) => Ok(json!({"stopped": true, "endpoint": endpoint})),
        Err(getter_rpc::local_ipc::CoreError::AlreadyRunning { pid }) => {
            let who = pid.map(|pid| format!(" (pid {pid})")).unwrap_or_default();
            let _ = writeln!(sink, "getter daemon already running{who} at {endpoint}");
            Err(CliError::Runtime(format!(
                "getter daemon already running{who}"
            )))
        }
        Err(error) => Err(CliError::Runtime(error.to_string())),
    }
}

fn execute_cli_in_daemon(
    _data_dir: &Path,
    args: &[String],
    cwd: &Path,
    _stdin: Option<&str>,
) -> Value {
    let _guard = CLI_CWD_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let previous = std::env::current_dir().ok();
    if cwd.is_dir() {
        let _ = std::env::set_current_dir(cwd);
    }
    let mut captured = Vec::new();
    IN_DAEMON.with(|flag| flag.set(true));
    let output = crate::run_with_command_sink(args.iter().cloned(), &mut captured);
    IN_DAEMON.with(|flag| flag.set(false));
    if let Some(previous) = previous {
        let _ = std::env::set_current_dir(previous);
    }
    let mut stderr = output.stderr;
    if !captured.is_empty() {
        stderr.push_str(&String::from_utf8_lossy(&captured));
    }
    json!({
        "stdout": output.stdout,
        "stderr": stderr,
        "exit_code": output.exit_code.code(),
    })
}

/// Forward a one-shot CLI invocation to the per-device daemon.
/// Returns `None` when the command must run in this process.
pub fn try_forward(args: &[String], sink: &mut dyn Write) -> Option<CliOutput> {
    if IN_DAEMON.with(Cell::get) {
        return None;
    }
    let invocation = crate::parse_args(args.iter().cloned()).ok()?;
    if matches!(
        invocation.command,
        crate::CliCommand::Daemon { .. }
            | crate::CliCommand::Serve { .. }
            | crate::CliCommand::DaemonConfigGet { .. }
            | crate::CliCommand::DaemonConfigSet { .. }
    ) {
        return None;
    }
    let data_dir = absolutize(&invocation.data_dir);
    let mut forwarded = args.to_vec();
    if matches!(invocation.command, crate::CliCommand::AppBuild { .. }) {
        let values: std::collections::BTreeMap<_, _> =
            getter_operations::config::build_override_names()
                .filter_map(|key| std::env::var(key).ok().map(|value| (key, value)))
                .collect();
        forwarded.extend(["--client-build-env".into(), json!(values).to_string()]);
    }
    let mut stdin_payload: Option<String> = None;
    if is_rpc_without_request(&invocation.command, &forwarded) {
        use std::io::{IsTerminal, Read};
        if std::io::stdin().is_terminal() {
            return None;
        }
        let mut buf = String::new();
        if std::io::stdin().read_to_string(&mut buf).is_err() {
            return None;
        }
        stdin_payload = Some(buf.clone());
        forwarded.push("--request".to_owned());
        forwarded.push(buf);
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let request = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "daemon.cli",
        "params": {
            "args": forwarded,
            "cwd": cwd,
            "stdin": stdin_payload,
        }
    })
    .to_string();

    let response = match getter_rpc::local_ipc::request_blocking(&data_dir, &request, "cli") {
        Ok(response) => response,
        Err(error) => {
            // No daemon and none could be started: run locally only if nobody holds the lock.
            if getter_rpc::local_ipc::auto_start_enabled(&data_dir)
                && !getter_rpc::instance_lock::is_held(&data_dir).unwrap_or(true)
            {
                return None;
            }
            return Some(CliOutput {
                exit_code: ExitCode::GenericFailure,
                stdout: crate::error_envelope(
                    invocation.command.name(),
                    &CliError::Runtime(format!("getter daemon unavailable: {error}")),
                ),
                stderr: String::new(),
            });
        }
    };
    let value: Value = serde_json::from_str(&response).ok()?;
    let result = value.get("result")?;
    let stdout = result
        .get("stdout")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let stderr = result
        .get("stderr")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let code = result.get("exit_code").and_then(Value::as_i64).unwrap_or(1) as i32;
    if !stderr.is_empty() {
        let _ = sink.write_all(stderr.as_bytes());
    }
    Some(CliOutput {
        exit_code: exit_code_from(code),
        stdout,
        stderr: String::new(),
    })
}

fn is_rpc_without_request(command: &crate::CliCommand, args: &[String]) -> bool {
    matches!(command, crate::CliCommand::JsonRpc { request: None })
        && !args.iter().any(|a| a == "--request")
}

fn absolutize(path: &Path) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    std::env::current_dir()
        .map(|cwd| cwd.join(path))
        .unwrap_or_else(|_| path.to_path_buf())
}

fn exit_code_from(code: i32) -> ExitCode {
    match code {
        0 => ExitCode::Success,
        2 => ExitCode::Usage,
        10 => ExitCode::Storage,
        20 => ExitCode::Migration,
        30 => ExitCode::Provider,
        40 => ExitCode::Download,
        _ => ExitCode::GenericFailure,
    }
}

fn check_key(key: &str) -> Result<(), CliError> {
    if key == "daemon.auto_start" {
        Ok(())
    } else {
        Err(CliError::Usage(format!(
            "unknown config key {key:?}; supported: daemon.auto_start"
        )))
    }
}

pub fn config_get(data_dir: &Path, key: &str) -> Result<Value, CliError> {
    check_key(key)?;
    Ok(json!({
        "key": key,
        "value": getter_rpc::local_ipc::auto_start_enabled(data_dir),
        "path": getter_rpc::local_ipc::daemon_config_path(data_dir),
    }))
}

/// Write `daemon.auto_start`. Goes through a running daemon; otherwise writes
/// directly while holding the data-dir lock.
pub fn config_set(data_dir: &Path, key: &str, value: &str) -> Result<Value, CliError> {
    check_key(key)?;
    let enabled = match value {
        "true" | "1" | "yes" | "on" => true,
        "false" | "0" | "no" | "off" => false,
        other => {
            return Err(CliError::Usage(format!(
                "daemon.auto_start must be true or false, got {other:?}"
            )))
        }
    };
    let data_dir = absolutize(data_dir);
    if IN_DAEMON.with(Cell::get) {
        getter_rpc::local_ipc::write_auto_start(&data_dir, enabled)
            .map_err(|e| CliError::Storage(e.to_string()))?;
        return config_get(&data_dir, key);
    }
    if getter_rpc::instance_lock::is_held(&data_dir).unwrap_or(false) {
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "daemon.cli",
            "params": {
                "args": ["getter", "--data-dir", data_dir.to_string_lossy(), "config", "set", key, value],
                "cwd": std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
            }
        })
        .to_string();
        let response = getter_rpc::local_ipc::request(&data_dir, &request);
        let response = block_on(response).map_err(|e| CliError::Runtime(e.to_string()))?;
        let parsed: Value =
            serde_json::from_str(&response).map_err(|e| CliError::Runtime(e.to_string()))?;
        if let Some(stdout) = parsed.pointer("/result/stdout").and_then(Value::as_str) {
            let envelope: Value = serde_json::from_str(stdout).unwrap_or(Value::Null);
            if envelope.get("ok").and_then(Value::as_bool) == Some(true) {
                return Ok(envelope.get("data").cloned().unwrap_or(envelope));
            }
        }
        return Err(CliError::Runtime(format!(
            "getter daemon did not update {key}: {response}"
        )));
    }
    match getter_rpc::instance_lock::try_acquire(&data_dir)
        .map_err(|e| CliError::Storage(e.to_string()))?
    {
        getter_rpc::instance_lock::LockAttempt::Acquired(lock) => {
            getter_rpc::local_ipc::write_auto_start(&data_dir, enabled)
                .map_err(|e| CliError::Storage(e.to_string()))?;
            drop(lock);
            config_get(&data_dir, key)
        }
        getter_rpc::instance_lock::LockAttempt::Held => Err(CliError::Runtime(
            "getter daemon is starting; retry config set".to_owned(),
        )),
    }
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    std::thread::scope(|_| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime")
            .block_on(future)
    })
}
