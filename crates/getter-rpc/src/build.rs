//! Local-only, procward-supervised builds. One slot covers both CLI and UI jobs.
use getter_operations::runtime_logs::{record_runtime_log, redact_secrets};
use serde_json::{json, Value};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

static STOPPING: AtomicBool = AtomicBool::new(false);
static RUNNING: AtomicBool = AtomicBool::new(false);

pub(crate) fn running() -> bool {
    RUNNING.load(Ordering::SeqCst)
}

struct Slot;

impl Slot {
    fn acquire() -> Result<Self, String> {
        RUNNING
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .map_err(|_| "a build is already running")?;
        let slot = Self;
        if STOPPING.load(Ordering::SeqCst) {
            return Err("daemon stopping".into());
        }
        Ok(slot)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        RUNNING.store(false, Ordering::Release);
    }
}

fn log(package_id: &str, level: &str, message: &str) {
    record_runtime_log(
        level,
        "getter::build",
        &redact_secrets(message),
        Some([("package_id".into(), json!(package_id))].into()),
    );
}

pub(crate) fn daemon_started() {
    STOPPING.store(false, Ordering::SeqCst);
}

pub(crate) async fn daemon_stopping() {
    STOPPING.store(true, Ordering::SeqCst);
    // Keep the profile lock until the controller has finished observing cleanup.
    while running() {
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
}

#[cfg(unix)]
mod task {
    use super::*;
    use rustix::fs::{fcntl_getfl, fcntl_setfl, OFlags};
    use std::io::{self, Read};
    use std::net::Shutdown;
    use std::os::fd::AsRawFd;
    use std::os::unix::{net::UnixStream, process::CommandExt};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    // Allow procward's 7.5s cleanup and final transport flush budgets.
    const CLEANUP: Duration = Duration::from_secs(16);
    const SCOPE: &str = if cfg!(target_os = "macos") {
        "best-effort"
    } else {
        "kernel"
    };
    const RESULT_LIMIT: usize = 1024 * 1024;

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum Reply {
        Result(Value),
        Error(String),
    }

    #[derive(Default)]
    struct Records {
        line: Vec<u8>,
        started: bool,
        result: Option<u8>,
        cleaned: bool,
    }

    impl Records {
        fn eof(&self) -> io::Result<u8> {
            self.result
                .filter(|_| self.cleaned)
                .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
        }

        fn push(&mut self, bytes: &[u8], pid: u32) -> io::Result<()> {
            for &byte in bytes {
                if self.cleaned || self.line.len() >= 255 && byte != b'\n' {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if byte != b'\n' {
                    self.line.push(byte);
                    continue;
                }
                let line =
                    std::str::from_utf8(&self.line).map_err(|_| io::ErrorKind::InvalidData)?;
                if !self.started && line == format!("PROCWARD/1 S {pid} {SCOPE}") {
                    self.started = true;
                } else if self.started && self.result.is_none() {
                    let code = line
                        .strip_prefix("PROCWARD/1 X ")
                        .and_then(|s| s.parse::<u8>().ok())
                        .filter(|code| line == format!("PROCWARD/1 X {code}"))
                        .ok_or(io::ErrorKind::InvalidData)?;
                    self.result = Some(code);
                } else if self.result.is_some() && line == format!("PROCWARD/1 C {SCOPE}") {
                    self.cleaned = true;
                } else {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                self.line.clear();
            }
            Ok(())
        }
    }

    // Retain only a bounded prefix, never emit a partial credential.
    fn relay(line: &mut Vec<u8>, bytes: &[u8], mut emit: impl FnMut(&str)) {
        const LIMIT: usize = 8192;
        for part in bytes.split_inclusive(|b| *b == b'\n') {
            line.extend_from_slice(&part[..part.len().min(LIMIT + 1 - line.len())]);
            if part.ends_with(b"\n") {
                if line.len() > LIMIT {
                    emit("[oversized build line omitted]");
                } else {
                    emit(String::from_utf8_lossy(line).trim_end());
                }
                line.clear();
            }
        }
    }

    fn pump(
        child: &mut Child,
        control: &mut UnixStream,
        package: &str,
    ) -> io::Result<(u8, Vec<u8>)> {
        let mut stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        fcntl_setfl(&stdout, fcntl_getfl(&stdout)? | OFlags::NONBLOCK)?;
        fcntl_setfl(&stderr, fcntl_getfl(&stderr)? | OFlags::NONBLOCK)?;
        control.set_nonblocking(true)?;
        let mut records = Records::default();
        let mut output = Vec::new();
        let mut line = Vec::new();
        let mut buf = [0; 8192];
        let mut eof = [false; 3];
        let mut cancelled = false;
        let startup = Instant::now() + Duration::from_secs(5);
        let mut deadline = None;
        loop {
            if !cancelled && STOPPING.load(Ordering::SeqCst) {
                control.shutdown(Shutdown::Write)?;
                cancelled = true;
            }
            let mut progress = false;
            let streams: [&mut dyn Read; 3] = [control, &mut stdout, &mut stderr];
            for (i, stream) in streams.into_iter().enumerate() {
                if eof[i] {
                    continue;
                }
                match stream.read(&mut buf) {
                    Ok(0) => {
                        eof[i] = true;
                        if i == 0 {
                            records.eof()?;
                        }
                        if i == 2 && !line.is_empty() {
                            relay(&mut line, b"\n", |s| log(package, "info", s));
                        }
                    }
                    Ok(n) => {
                        progress = true;
                        let bytes = &buf[..n];
                        match i {
                            0 => records.push(bytes, child.id())?,
                            1 => output.extend_from_slice(
                                &bytes[..n.min(RESULT_LIMIT + 1 - output.len())],
                            ),
                            _ => relay(&mut line, bytes, |s| log(package, "info", s)),
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            let status = child.try_wait()?;
            if let Some(status) = status {
                if eof == [true; 3] {
                    let code = records.result.ok_or(io::ErrorKind::UnexpectedEof)?;
                    if status.code() != Some(i32::from(code)) {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    return Ok((code, output));
                }
            }
            // A healthy build has no runtime limit between S and X.
            if cancelled
                || status.is_some()
                || records.started && (!records.line.is_empty() || records.result.is_some())
            {
                deadline.get_or_insert_with(|| Instant::now() + CLEANUP);
            }
            if (!records.started && Instant::now() >= startup)
                || deadline.is_some_and(|t| Instant::now() >= t)
            {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if !progress {
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    pub(super) fn supervise(
        data_dir: &Path,
        package: &str,
        host: Option<&str>,
        fingerprint: &str,
        install: bool,
        overrides: Option<&std::collections::BTreeMap<String, String>>,
    ) -> Result<Value, String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let dir = std::path::absolute(data_dir).map_err(|e| e.to_string())?;
        let sibling = exe.with_file_name("procward");
        let (mut control, peer) = UnixStream::pair().map_err(|e| e.to_string())?;
        // procward rejects descriptors 0..=2. Keep both ends CLOEXEC in the parent.
        let fd = rustix::io::fcntl_dupfd_cloexec(peer, 3).map_err(|e| e.to_string())?;
        let mut owner = Command::new(if sibling.is_file() {
            sibling.as_path()
        } else {
            Path::new("procward")
        });
        if let Some(values) = overrides {
            for name in getter_operations::config::build_override_names() {
                owner.env_remove(name);
                if let Some(value) = values.get(name) {
                    owner.env(name, value);
                }
            }
        }
        owner
            .args(["run", "--control-fd"])
            .arg(fd.as_raw_fd().to_string())
            .arg("--")
            .arg(exe)
            .arg("--getter-build-worker")
            .arg(dir)
            .args([
                package,
                host.unwrap_or_default(),
                fingerprint,
                if install { "install" } else { "build" },
            ]);
        // SAFETY: only async-signal-safe fcntl runs in the child before exec.
        unsafe {
            owner.pre_exec(move || {
                rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::empty())?;
                Ok(())
            });
        }
        let lease = getter_operations::build::ContainerLease::attach(&mut owner)
            .map_err(|e| e.to_string())?;
        let mut child = owner
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot start procward: {e}"))?;
        drop(owner); // Drop the parent's peer immediately so EOF is meaningful.
        let result = pump(&mut child, &mut control, package);
        drop(control);
        let outcome = result.map_err(|e| {
            let until = Instant::now() + CLEANUP;
            while matches!(child.try_wait(), Ok(None)) {
                if Instant::now() >= until {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            format!("procward cleanup unconfirmed: {e}")
        });
        if let Err(error) = lease.cleanup() {
            log(
                package,
                "error",
                &format!("OCI cleanup unconfirmed: {error}"),
            );
            if outcome.as_ref().is_ok_and(|(code, _)| *code == 0) {
                return Err(error);
            }
        }
        let (code, bytes) = outcome?;
        if bytes.len() > RESULT_LIMIT {
            return Err("build result too large".into());
        }
        match serde_json::from_slice(&bytes) {
            Ok(Reply::Error(message)) => Err(message),
            Ok(Reply::Result(value)) if code == 0 => Ok(value),
            _ if code != 0 => Err(format!("build worker failed: {code}")),
            _ => Err("invalid build worker response".into()),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn control_requires_matched_order_scope_and_pid() {
            let mut records = Records::default();
            let valid = format!("PROCWARD/1 S 42 {SCOPE}\nPROCWARD/1 X 3\nPROCWARD/1 C {SCOPE}\n");
            for byte in valid.bytes() {
                records.push(&[byte], 42).unwrap();
            }
            assert_eq!(records.eof().unwrap(), 3);
            let mut missing_cleanup = Records::default();
            missing_cleanup
                .push(valid.split("PROCWARD/1 C").next().unwrap().as_bytes(), 42)
                .unwrap();
            assert!(missing_cleanup.eof().is_err());
            assert!(records.push(b"extra", 42).is_err());
            for invalid in [
                valid.replace("42", "43"),
                valid.replace(SCOPE, "other"),
                valid.replace("X 3", "X 256"),
                valid.replace("X 3", "E 125"),
                valid.replace("PROCWARD/1 X 3\n", ""),
                "x".repeat(256),
            ] {
                assert!(Records::default().push(invalid.as_bytes(), 42).is_err());
            }
        }

        #[test]
        fn relay_drops_whole_oversized_lines_then_resumes() {
            let mut line = Vec::new();
            let mut lines = Vec::new();
            relay(&mut line, &[b'x'; 9000], |_| panic!());
            relay(&mut line, b"secret\nnext\n", |s| lines.push(s.to_owned()));
            assert_eq!(lines, ["[oversized build line omitted]", "next"]);
        }
    }
}

pub fn run(
    data_dir: &Path,
    package_id: &str,
    host: Option<&str>,
    fingerprint: &str,
    install: bool,
    overrides: Option<&std::collections::BTreeMap<String, String>>,
) -> Result<Value, String> {
    run_reserved(
        Slot::acquire()?,
        data_dir,
        package_id,
        host,
        fingerprint,
        install,
        overrides,
    )
}

fn run_reserved(
    _slot: Slot,
    data_dir: &Path,
    package_id: &str,
    host: Option<&str>,
    fingerprint: &str,
    install: bool,
    overrides: Option<&std::collections::BTreeMap<String, String>>,
) -> Result<Value, String> {
    #[cfg(not(unix))]
    let result: Result<Value, String> = {
        let _ = (data_dir, host, fingerprint, install, overrides);
        Err("procward task control unavailable on this platform".into())
    };
    #[cfg(unix)]
    let result = task::supervise(data_dir, package_id, host, fingerprint, install, overrides)
        .map_err(|message| redact_secrets(&message));
    match &result {
        Ok(value) => {
            let paths = value["artifacts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|artifact| artifact["path"].as_str())
                .collect::<Vec<_>>();
            log(
                package_id,
                "info",
                &format!("Build succeeded: {}", paths.join(", ")),
            );
        }
        Err(message) => log(package_id, "error", message),
    }
    result
}

fn valid_host(host: &str) -> bool {
    let valid =
        |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_');
    host.split_once('-')
        .is_some_and(|(os, arch)| valid(os) && valid(arch))
}

fn params(value: &Value, start: bool) -> Option<(&str, Option<&str>, Option<&str>)> {
    let object = value.as_object()?;
    let package = value["package_id"].as_str()?;
    if package.trim().is_empty()
        || package.chars().any(char::is_control)
        || package.contains('\\')
        || package
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
    {
        return None;
    }
    let host = match object.get("host") {
        Some(v) => Some(v.as_str().filter(|h| valid_host(h))?),
        None => None,
    };
    if object.len() != 1 + usize::from(host.is_some()) + usize::from(start) {
        return None;
    }
    let fingerprint = if start {
        Some(value["fingerprint"].as_str().filter(|s| {
            s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })?)
    } else {
        None
    };
    Some((package, host, fingerprint))
}

pub(crate) fn handle(data_dir: &Path, method: &str, request: &Value) -> String {
    let id = &request["id"];
    let error = |code: i32, message: &str| {
        json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}).to_string()
    };
    let Some((package, host, fingerprint)) = params(&request["params"], method == "build.start")
    else {
        return error(-32602, "invalid build parameters");
    };
    let result = if let Some(fingerprint) = fingerprint {
        let slot = match Slot::acquire() {
            Ok(slot) => slot,
            Err(message) => return error(-32000, &message),
        };
        let dir = data_dir.to_owned();
        let package = package.to_owned();
        let host = host.map(str::to_owned);
        let fingerprint = fingerprint.to_owned();
        std::thread::Builder::new()
            .spawn(move || {
                let _ = run_reserved(
                    slot,
                    &dir,
                    &package,
                    host.as_deref(),
                    &fingerprint,
                    false,
                    None,
                );
            })
            .map(|_| json!({"accepted":true}))
            .map_err(|e| e.to_string())
    } else {
        getter_operations::build::preview(data_dir, package, host)
    };
    match result {
        Ok(value) => json!({"jsonrpc":"2.0","id":id,"result":value}).to_string(),
        Err(message) => error(-32000, &redact_secrets(&message)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_methods_are_local_and_validate_before_launch() {
        let dir = tempfile::tempdir().unwrap();
        let fingerprint = "a".repeat(64);
        let valid =
            json!({"package_id":"cat/pkg", "host":"linux-x86_64", "fingerprint":fingerprint});
        assert!(params(&valid, true).is_some());
        assert!(params(&valid, false).is_none());
        for method in ["build.preview", "build.start"] {
            for invalid in [
                json!({"package_id":"cat/pkg", "install":true, "fingerprint":fingerprint}),
                json!({"package_id":"../pkg"}),
                json!({"package_id":"pkg", "host":null}),
                json!({"package_id":"pkg", "host":"/tmp/file"}),
                json!({"package_id":"pkg", "fingerprint":"bad"}),
            ] {
                let line =
                    json!({"jsonrpc":"2.0","id":1,"method":method,"params":invalid}).to_string();
                let local = crate::local_ipc::dispatch_core(dir.path(), &line);
                let network = crate::handle_json_rpc_at(dir.path(), &line);
                assert_eq!(
                    serde_json::from_str::<Value>(&local).unwrap()["error"]["code"],
                    -32602
                );
                assert_eq!(
                    serde_json::from_str::<Value>(&network).unwrap()["error"]["code"],
                    -32601
                );
            }
        }
    }

    #[test]
    fn build_slot_prevents_duplicates_and_releases_on_drop() {
        let slot = Slot::acquire().unwrap();
        assert!(running());
        assert!(Slot::acquire().is_err());
        drop(slot);
        assert!(!running());
    }
}
