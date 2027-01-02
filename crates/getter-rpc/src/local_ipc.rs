//! Local IPC transport for the per-device getter core.
//!
//! One abstraction for every platform: `interprocess` local sockets, which are
//! Unix domain sockets on Linux/macOS/FreeBSD and named pipes on Windows. The
//! core serves newline-delimited JSON-RPC (the same framing and dispatcher as
//! the TCP transport) and never opens a TCP port.
//!
//! Endpoint naming: `<data_dir>/upgradeall.sock` (mode 0600) on Unix, and the
//! namespaced name `upgradeall-<hash of data dir>` (named pipe with a
//! current-user-only security descriptor) on Windows.

use crate::instance_lock::{self, InstanceLock, LockAttempt};
use crate::pairing::Contacts;
use interprocess::local_socket::tokio::{Listener, Stream};
use interprocess::local_socket::traits::tokio::{Listener as _, Stream as _};
use interprocess::local_socket::{GenericFilePath, ListenerOptions, Name, ToFsName};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};

pub const SOCKET_FILE_NAME: &str = "upgradeall.sock";
const DEFAULT_IDLE_GRACE: Duration = Duration::from_secs(5);
const MAX_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Idle grace period before the core exits after its last client disconnects.
fn idle_grace() -> Duration {
    std::env::var("GETTER_CORE_IDLE_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_millis)
        .unwrap_or(DEFAULT_IDLE_GRACE)
}

fn endpoint_id(data_dir: &Path) -> String {
    use sha2::{Digest, Sha256};
    let canon = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    let mut text = canon.to_string_lossy().to_lowercase();
    if let Some(stripped) = text.strip_prefix(r"\\?\") {
        text = stripped.to_owned();
    }
    let digest = Sha256::digest(text.as_bytes());
    digest.iter().take(16).map(|b| format!("{b:02x}")).collect()
}

/// Filesystem-style endpoint path derived from `data_dir`.
///
/// Unix: `<data_dir>/upgradeall.sock`. Windows: `\\.\pipe\upgradeall-<hash>`,
/// which `GenericFilePath` maps to a local named pipe.
pub fn endpoint_path(data_dir: &Path) -> PathBuf {
    if cfg!(windows) {
        PathBuf::from(format!(r"\\.\pipe\upgradeall-{}", endpoint_id(data_dir)))
    } else {
        data_dir.join(SOCKET_FILE_NAME)
    }
}

/// The local socket name for the core that owns `data_dir`.
pub fn endpoint_for(data_dir: &Path) -> std::io::Result<Name<'static>> {
    endpoint_path(data_dir)
        .to_fs_name::<GenericFilePath>()
        .map(|name| name.into_owned())
}

/// Human-readable endpoint for diagnostics and the lock file.
pub fn endpoint_name(data_dir: &Path) -> String {
    endpoint_path(data_dir).to_string_lossy().into_owned()
}

/// Restrict the endpoint to the current user.
fn restrict_to_current_user(options: ListenerOptions<'_>) -> std::io::Result<ListenerOptions<'_>> {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "freebsd"))]
    {
        use interprocess::os::unix::local_socket::ListenerOptionsExt;
        Ok(options.mode(0o600))
    }
    #[cfg(windows)]
    {
        use interprocess::os::windows::local_socket::ListenerOptionsExt;
        use interprocess::os::windows::security_descriptor::SecurityDescriptor;
        // Protected DACL: only the object owner (the creating user).
        let sddl = widestring::U16CString::from_str("D:P(A;;GA;;;OW)")
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        let sd = SecurityDescriptor::deserialize(&sddl)?;
        Ok(options.security_descriptor(sd))
    }
    // Other Unix systems cannot `fchmod` a socket; see `create_listener`.
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        windows
    )))]
    {
        Ok(options)
    }
}

/// macOS and other Unix systems reject `fchmod` on a socket, so the socket file
/// gets mode 0600 from the umask at `bind` time. There is no moment at which
/// another user can connect. Files other threads create meanwhile only get
/// stricter permissions.
#[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_os = "freebsd"))
))]
fn create_listener(options: ListenerOptions<'_>) -> std::io::Result<Listener> {
    use rustix::fs::Mode;
    let previous = rustix::process::umask(Mode::from_raw_mode(0o177));
    let listener = options.create_tokio();
    rustix::process::umask(previous);
    listener
}

#[cfg(not(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_os = "freebsd"))
)))]
fn create_listener(options: ListenerOptions<'_>) -> std::io::Result<Listener> {
    options.create_tokio()
}

fn bind_listener(data_dir: &Path) -> std::io::Result<Listener> {
    let name = endpoint_for(data_dir)?;
    // Never unlink a relative socket from a forwarded CLI call's working directory.
    // run_core also cleans up using the absolute profile path.
    let options = ListenerOptions::new()
        .name(name.borrow())
        .reclaim_name(data_dir.is_absolute())
        .try_overwrite(true);
    create_listener(restrict_to_current_user(options)?)
}

/// Handle one JSON-RPC request inside the core. Server control methods
/// (`rpc.server.*`) and bridge methods (`core.bridge`) are available here
/// because the IPC endpoint is restricted to the current user.
pub fn dispatch_core(data_dir: &Path, line: &str) -> String {
    dispatch(data_dir, line, None)
}

fn dispatch(data_dir: &Path, line: &str, _contacts: Option<&Contacts>) -> String {
    if let Some(response) = handle_local_request(data_dir, line) {
        return response;
    }
    if let Some(response) = crate::handle_server_control_json_rpc(data_dir, line) {
        return response;
    }
    #[cfg(feature = "lua")]
    if let Some(response) = crate::core_bridge::handle_with_contacts(data_dir, line, _contacts) {
        return response;
    }
    crate::handle_json_rpc_at(data_dir, line)
}

/// Serve newline-delimited JSON-RPC on any AsyncRead + AsyncWrite connection.
async fn serve_ipc_connection<S>(stream: S, data_dir: PathBuf, contacts: Option<Arc<Contacts>>)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut lines = BufReader::new(reader);
    loop {
        let mut buf = Vec::new();
        match read_line_limited(&mut lines, &mut buf, MAX_FRAME_BYTES).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let line = String::from_utf8_lossy(&buf).trim().to_owned();
        if line.is_empty() {
            continue;
        }
        #[cfg(feature = "lua")]
        if let Some(host) = contacts.as_ref() {
            if line.len() <= 512
                && serde_json::from_str::<Value>(&line).ok()
                    == Some(json!({
                        "jsonrpc":"2.0", "method":"core.bridge",
                        "params":{"method":"watchPeerReviews", "args":{}}
                    }))
            {
                // A watch owns this IPC connection. EOF or a second request ends the watch.
                tokio::select! {
                    _ = lines.fill_buf() => {},
                    _ = watch_reviews(&mut writer, &host.inbox) => {},
                }
                break;
            }
        }
        let dir = data_dir.clone();
        let contacts = contacts.clone();
        let response = tokio::task::spawn_blocking(move || dispatch(&dir, &line, contacts.as_deref()))
            .await
            .unwrap_or_else(|_| {
                json!({"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"core dispatch panicked"}})
                    .to_string()
            });
        if writer.write_all(response.as_bytes()).await.is_err()
            || writer.write_all(b"\n").await.is_err()
        {
            break;
        }
    }
    let _ = writer.shutdown().await;
}

#[cfg(feature = "lua")]
async fn watch_reviews(
    writer: &mut (impl AsyncWrite + Unpin),
    inbox: &crate::pairing::PairingInbox,
) -> std::io::Result<()> {
    let mut changes = inbox.review_changes();
    let mut previous = None;
    'snapshot: loop {
        // Re-read the live slots, not a queue of stale prompts. A late subscriber gets a snapshot.
        changes.borrow_and_update();
        let current = inbox.incoming_review();
        let id = current
            .as_ref()
            .map(|(prompt, _)| prompt.pairing_id.clone());
        if previous.as_ref() != Some(&id) {
            let expires = current.as_ref().map(|(_, deadline)| *deadline);
            let params = match current {
                Some((prompt, deadline)) => {
                    crate::pairing::PairingReply::Review(prompt, deadline).into_json()
                }
                None => json!({}),
            };
            let event = json!({"jsonrpc":"2.0", "method":"peer.review", "params":params});
            let frame = format!("{event}\n");
            let mut rest = frame.as_bytes();
            while !rest.is_empty() {
                let written = tokio::select! {
                    biased;
                    _ = sleep_until_opt(expires) => None,
                    _ = changes.changed() => None,
                    result = std::future::poll_fn(|cx| {
                        // Sleep wakes at tick granularity. Check the exact cutoff on every poll.
                        if expires.is_some_and(|at| tokio::time::Instant::now() >= at) {
                            return std::task::Poll::Ready(None);
                        }
                        std::pin::Pin::new(&mut *writer).poll_write(cx, rest).map(Some)
                    }) => result.transpose()?,
                };
                match written {
                    Some(0) => return Err(std::io::ErrorKind::WriteZero.into()),
                    Some(n) => rest = &rest[n..],
                    None if rest.len() == frame.len() => continue 'snapshot,
                    // Never append another snapshot to an obsolete partial line.
                    None => return Ok(()),
                }
            }
            writer.flush().await?;
            previous = Some(id);
        }
        if changes.changed().await.is_err() {
            return Ok(());
        }
    }
}

#[cfg(all(test, feature = "lua"))]
#[tokio::test(start_paused = true)]
async fn a_blocked_watch_skips_a_withdrawn_prompt() {
    blocked_watch(false).await;
}

#[cfg(all(test, feature = "lua"))]
#[tokio::test(start_paused = true)]
async fn a_partial_watch_frame_is_closed_on_expiry() {
    blocked_watch(true).await;
}

#[cfg(all(test, feature = "lua"))]
async fn blocked_watch(partial: bool) {
    use getter_operations::local_settings::{grants::PeerSession, local_node_id, pairing::Target};
    use tokio::io::{duplex, AsyncReadExt};
    let dir = tempfile::tempdir().unwrap();
    let peer = PeerSession::from_transport(
        dir.path(),
        &local_node_id(dir.path()).unwrap().to_string(),
        [1; 32],
        "6b7f65f1-d448-44dc-9d14-648efc275752",
        [2; 32],
    )
    .unwrap()
    .with_target(Target::incoming("127.0.0.1:4123".parse().unwrap()));
    let inbox = crate::pairing::PairingInbox::new(1);
    // Resume exactly at a sub-millisecond cutoff, before Tokio's rounded timer tick.
    let budget = Duration::from_micros(100_001);
    let slot = inbox
        .begin(
            peer.review([3; 32]).unwrap(),
            [3; 32],
            tokio::time::Instant::now() + budget,
        )
        .unwrap();
    slot.announce_incoming();
    let (mut sender, receiver) = duplex(1);
    if !partial {
        sender.write_u8(b'x').await.unwrap();
    }
    let mut reader = BufReader::new(receiver);
    let watch = tokio::spawn(async move { watch_reviews(&mut sender, &inbox).await.unwrap() });
    tokio::task::yield_now().await;
    if partial {
        tokio::time::advance(budget).await;
    } else {
        drop(slot);
        assert_eq!(reader.read_u8().await.unwrap(), b'x');
    }
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(1), reader.read_line(&mut line))
        .await
        .unwrap()
        .unwrap();
    if partial {
        assert_eq!(line, "{");
        watch.await.unwrap();
    } else {
        assert_eq!(
            serde_json::from_str::<Value>(&line).unwrap()["params"],
            json!({})
        );
        watch.abort();
    }
}

async fn read_line_limited<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    limit: usize,
) -> std::io::Result<usize> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return Ok(out.len());
        }
        if let Some(pos) = available.iter().position(|b| *b == b'\n') {
            out.extend_from_slice(&available[..pos]);
            reader.consume(pos + 1);
            return Ok(out.len().max(1));
        }
        let len = available.len();
        out.extend_from_slice(available);
        reader.consume(len);
        if out.len() > limit {
            return Err(std::io::Error::other("request too large"));
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    #[error("already running{}", .pid.map(|pid| format!(" (pid {pid})")).unwrap_or_default())]
    AlreadyRunning { pid: Option<u32> },
    #[error("core IPC error: {0}")]
    Io(#[from] std::io::Error),
}

/// Run the daemon for `data_dir`.
///
/// `idle_exit`: when true (auto-spawned instance), exit after the idle grace
/// period with no connected client. When false (foreground `getter daemon`),
/// run until SIGTERM/SIGINT/Ctrl-C.
/// Returns `AlreadyRunning` when another daemon holds the lock.
pub async fn run_core(data_dir: PathBuf, mode: &str, idle_exit: bool) -> Result<(), CoreError> {
    serve_core(data_dir, mode, idle_exit, None).await
}

/// A trusted desktop launcher supplies the host and its runtime, never an IPC parameter.
/// Call outside Tokio. The host must use an absolute profile and have I/O and timers enabled.
#[cfg(feature = "lua")]
pub fn run_core_with_host(
    host: crate::pairing::LocalHost,
    mode: &str,
    idle_exit: bool,
) -> Result<(), CoreError> {
    if !host.data_dir().is_absolute() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected an absolute peer profile",
        )
        .into());
    }
    host.runtime().block_on(serve_core(
        host.data_dir().to_owned(),
        mode,
        idle_exit,
        Some(host.contacts.clone()),
    ))
}

async fn serve_core(
    data_dir: PathBuf,
    mode: &str,
    idle_exit: bool,
    contacts: Option<Arc<Contacts>>,
) -> Result<(), CoreError> {
    // Keep short relative socket names within the Unix path limit. Pin all state
    // before a forwarded CLI call can change the process working directory.
    let bind_dir = data_dir;
    let data_dir = std::path::absolute(&bind_dir)?;
    let mut lock: InstanceLock = match instance_lock::try_acquire(&data_dir)? {
        LockAttempt::Acquired(lock) => lock,
        LockAttempt::Held => {
            let pid = instance_lock::read_owner(&data_dir)
                .and_then(|owner| owner.get("pid").and_then(Value::as_u64))
                .map(|pid| pid as u32);
            return Err(CoreError::AlreadyRunning { pid });
        }
    };
    lock.write_owner(mode, &endpoint_name(&data_dir))?;
    let listener = bind_listener(&bind_dir)?;
    let grace = idle_exit.then(idle_grace);
    #[cfg(feature = "lua")]
    crate::build::daemon_started();
    let result = serve_until_idle(listener, data_dir.clone(), grace, contacts.as_ref()).await;
    #[cfg(feature = "lua")]
    crate::build::daemon_stopping().await;
    if let Some(contacts) = contacts {
        contacts.stop().await;
    }
    result?;
    let socket_path = data_dir.join(SOCKET_FILE_NAME);
    if socket_path.exists() {
        let _ = std::fs::remove_file(&socket_path);
    }
    drop(lock);
    Ok(())
}

/// Platform-neutral accept loop with idle shutdown.
async fn serve_until_idle(
    listener: Listener,
    data_dir: PathBuf,
    grace: Option<Duration>,
    contacts: Option<&Arc<Contacts>>,
) -> std::io::Result<()> {
    let mut active: usize = 0;
    let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
    // Start the grace period immediately so a daemon nobody connects to still exits.
    let mut idle_since: Option<tokio::time::Instant> = grace.map(|_| tokio::time::Instant::now());
    loop {
        let idle_deadline = match (idle_since, grace) {
            (Some(t), Some(grace)) => Some(t + grace),
            _ => None,
        };
        tokio::select! {
            accepted = listener.accept() => {
                if let Ok(stream) = accepted {
                    active += 1;
                    idle_since = None;
                    let dir = data_dir.clone();
                    let done = done_tx.clone();
                    let contacts = contacts.cloned();
                    tokio::spawn(async move {
                        serve_ipc_connection(stream, dir, contacts).await;
                        let _ = done.send(());
                    });
                }
            }
            Some(()) = done_rx.recv() => {
                active = active.saturating_sub(1);
                if active == 0 && grace.is_some() {
                    idle_since = Some(tokio::time::Instant::now());
                }
            }
            _ = sleep_until_opt(idle_deadline) => {
                #[cfg(feature = "lua")]
                let busy = crate::build::running();
                #[cfg(not(feature = "lua"))]
                let busy = false;
                if !busy {
                    break;
                }
                // The submitting UI may disconnect before its build finishes.
                idle_since = Some(tokio::time::Instant::now() + Duration::from_millis(250));
            }
            _ = shutdown_signal() => break,
        }
    }
    Ok(())
}

async fn sleep_until_opt(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending::<()>().await,
    }
}

async fn shutdown_signal() {
    let terminate = async {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            match signal(SignalKind::terminate()) {
                Ok(mut term) => {
                    term.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        }
        #[cfg(not(unix))]
        {
            std::future::pending::<()>().await;
        }
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate => {}
    }
}

/// Connect to a running core. Errors when no core is listening.
pub async fn connect(data_dir: &Path) -> std::io::Result<Stream> {
    let name = endpoint_for(data_dir)?;
    Stream::connect(name.borrow()).await
}

/// Send one JSON-RPC request on an open connection and read one response line.
pub async fn request_on<S>(stream: &mut S, request: &str) -> std::io::Result<String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream.write_all(request.trim_end().as_bytes()).await?;
    stream.write_all(b"\n").await?;
    stream.flush().await?;
    let mut reader = BufReader::new(stream);
    let mut buf = Vec::new();
    let n = read_line_limited(&mut reader, &mut buf, MAX_FRAME_BYTES).await?;
    if n == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "core closed the connection",
        ));
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// One request on a fresh connection.
pub async fn request(data_dir: &Path, request: &str) -> std::io::Result<String> {
    let mut stream = connect(data_dir).await?;
    request_on(&mut stream, request).await
}

/// Locate the core executable: `GETTER_CORE_BIN`, a sibling `upa`/`getter-cli`
/// of the current executable or its parent directory, near the loaded module, then PATH.
pub fn find_core_executable() -> Option<PathBuf> {
    if let Some(explicit) = std::env::var_os("GETTER_CORE_BIN") {
        let path = PathBuf::from(explicit);
        if path.is_file() {
            return Some(path);
        }
    }
    let names: &[&str] = if cfg!(windows) {
        &["upa.exe", "getter-cli.exe", "getter.exe"]
    } else {
        &["upa", "getter-cli", "getter"]
    };
    if let Ok(exe) = std::env::current_exe() {
        let exe_name = exe.file_name().map(|n| n.to_string_lossy().into_owned());
        if let Some(name) = &exe_name {
            if names.iter().any(|n| n == name) {
                return Some(exe.clone());
            }
        }
        let mut dir = exe.parent().map(Path::to_path_buf);
        for _ in 0..3 {
            let Some(d) = dir else { break };
            for name in names {
                let candidate = d.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
            dir = d.parent().map(Path::to_path_buf);
        }
    }
    if let Some(dir) = crate::core_location::loaded_module_dir() {
        if let Some(candidate) = crate::core_location::find_near(dir, names) {
            return Some(candidate);
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path) {
            for name in names {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

fn spawn_core(data_dir: &Path, mode: &str) -> std::io::Result<()> {
    let exe = find_core_executable().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "cannot find the getter core executable (upa/getter-cli); set GETTER_CORE_BIN",
        )
    })?;
    let mut command = std::process::Command::new(exe);
    command
        .arg("--data-dir")
        .arg(data_dir)
        .arg("daemon")
        .arg("--detach")
        .arg("--idle-exit")
        .arg("--client-mode")
        .arg(mode)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    detach(&mut command);
    let mut child = command.spawn()?;
    // Reap the daemon when it exits so a long-lived client does not keep a zombie.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

fn detach(command: &mut std::process::Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // New session: leaves the terminal session and survives SIGHUP/terminal close.
        unsafe {
            command.pre_exec(|| {
                rustix::process::setsid()
                    .map(|_| ())
                    .map_err(std::io::Error::from)
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = command;
}

/// Connect to the running core, spawning a detached one when none is running.
/// Concurrent starters are safe: only one spawned core wins the lock and the
/// losers exit, while every client connects to the winner.
pub async fn connect_or_spawn(data_dir: &Path, mode: &str) -> std::io::Result<Stream> {
    if let Ok(stream) = connect(data_dir).await {
        return Ok(stream);
    }
    if !auto_start_enabled(data_dir) {
        // A daemon that is starting holds the lock before it listens; wait briefly.
        if instance_lock::is_held(data_dir).unwrap_or(false) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while tokio::time::Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
                if let Ok(stream) = connect(data_dir).await {
                    return Ok(stream);
                }
            }
        }
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotConnected,
            "getter daemon is not running and daemon.auto_start is false; start it with `getter daemon` or a service manager",
        ));
    }
    getter_core::private_dirs::create_dir_all(data_dir)?;
    spawn_core(data_dir, mode)?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut respawned = false;
    loop {
        match connect(data_dir).await {
            Ok(stream) => return Ok(stream),
            Err(error) => {
                if tokio::time::Instant::now() >= deadline {
                    return Err(std::io::Error::new(
                        error.kind(),
                        format!("getter core did not start: {error}"),
                    ));
                }
                if !respawned && !instance_lock::is_held(data_dir).unwrap_or(true) {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    if connect(data_dir).await.is_err()
                        && !instance_lock::is_held(data_dir).unwrap_or(true)
                    {
                        respawned = true;
                        let _ = spawn_core(data_dir, mode);
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

/// Blocking helper for embedders (FFI): send a JSON-RPC request to the core.
pub fn request_blocking(data_dir: &Path, request: &str, mode: &str) -> Result<String, String> {
    let data_dir = data_dir.to_path_buf();
    let request = request.to_owned();
    let mode = mode.to_owned();
    let run = move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        runtime.block_on(async move {
            let mut stream = connect_or_spawn(&data_dir, &mode)
                .await
                .map_err(|e| e.to_string())?;
            request_on(&mut stream, &request)
                .await
                .map_err(|e| e.to_string())
        })
    };
    std::thread::spawn(run)
        .join()
        .map_err(|_| "core client thread panicked".to_owned())?
}

/// Keep a session connection open in the background so the core stays alive
/// while this UI process lives. Safe to call repeatedly.
pub fn hold_session(data_dir: &Path, mode: &str) {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static HELD: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    let key = data_dir.to_path_buf();
    {
        let mut held = HELD.get_or_init(Default::default).lock().unwrap();
        if !held.insert(key.clone()) {
            return;
        }
    }
    let mode = mode.to_owned();
    std::thread::spawn(move || {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        runtime.block_on(async move {
            loop {
                if let Ok(mut stream) = connect_or_spawn(&key, &mode).await {
                    use tokio::io::AsyncReadExt;
                    let mut buf = [0u8; 16];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {}
                        }
                    }
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        });
    });
}

/// JSON description of the endpoint for diagnostics.
pub fn describe(data_dir: &Path) -> Value {
    json!({
        "endpoint": endpoint_name(data_dir),
        "lock": instance_lock::lock_path(data_dir),
        "owner": instance_lock::read_owner(data_dir),
    })
}

/// Executes a forwarded CLI invocation inside the daemon.
/// Arguments: data dir, argv (including program name), client cwd, optional stdin.
pub type CliHandler = fn(&Path, &[String], &Path, Option<&str>) -> Value;

static CLI_HANDLER: std::sync::OnceLock<CliHandler> = std::sync::OnceLock::new();

/// Register the CLI executor. Called by the `getter daemon` process.
pub fn set_cli_handler(handler: CliHandler) {
    let _ = CLI_HANDLER.set(handler);
}

fn handle_local_request(data_dir: &Path, line: &str) -> Option<String> {
    let value: Value = serde_json::from_str(line).ok()?;
    let method = value.get("method")?.as_str()?;
    #[cfg(feature = "lua")]
    if matches!(method, "build.preview" | "build.start") {
        return Some(crate::build::handle(data_dir, method, &value));
    }
    if method != "daemon.cli" {
        return None;
    }
    let id = value.get("id").cloned().unwrap_or(Value::Null);
    let Some(handler) = CLI_HANDLER.get() else {
        return Some(
            json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"daemon.cli is unavailable"}})
                .to_string(),
        );
    };
    let params = value.get("params").cloned().unwrap_or_else(|| json!({}));
    let args: Vec<String> = params
        .get("args")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let cwd = params
        .get("cwd")
        .and_then(Value::as_str)
        .map(PathBuf::from)
        .unwrap_or_else(|| data_dir.to_path_buf());
    let stdin = params.get("stdin").and_then(Value::as_str);
    let result = handler(data_dir, &args, &cwd, stdin);
    Some(json!({"jsonrpc":"2.0","id":id,"result":result}).to_string())
}

/// `{data_dir}/etc/getter/daemon.conf`
pub fn daemon_config_path(data_dir: &Path) -> PathBuf {
    data_dir.join("etc").join("getter").join("daemon.conf")
}

/// `daemon.auto_start` (default true). Read directly from the config file.
pub fn auto_start_enabled(data_dir: &Path) -> bool {
    let Ok(text) = std::fs::read_to_string(daemon_config_path(data_dir)) else {
        return true;
    };
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((key, value)) = line.split_once('=') {
            if key.trim() == "auto_start" {
                return !matches!(value.trim(), "false" | "0" | "no" | "off");
            }
        }
    }
    true
}

/// Write `daemon.auto_start` directly. Callers coordinate with the lock.
pub fn write_auto_start(data_dir: &Path, enabled: bool) -> std::io::Result<()> {
    let path = daemon_config_path(data_dir);
    if let Some(parent) = path.parent() {
        getter_core::private_dirs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("conf.tmp");
    std::fs::write(&tmp, format!("auto_start = {enabled}\n"))?;
    std::fs::rename(tmp, path)
}
