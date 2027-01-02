//! Device-wide single-core lock: `<data_dir>/upgradeall.lock`.
//!
//! The OS exclusive file lock (`File::try_lock`, flock on Unix/FreeBSD/macOS,
//! LockFileEx on Windows) is the source of truth. The file is never deleted or
//! recreated to take ownership; its contents (pid, mode, endpoint) are only
//! diagnostics for other processes.

use serde_json::{json, Value};
use std::fs::{File, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

pub const LOCK_FILE_NAME: &str = "upgradeall.lock";

#[derive(Debug)]
pub struct InstanceLock {
    file: File,
}

#[derive(Debug)]
pub enum LockAttempt {
    Acquired(InstanceLock),
    Held,
}

pub fn lock_path(data_dir: &Path) -> PathBuf {
    data_dir.join(LOCK_FILE_NAME)
}

/// Try to become the core that owns `data_dir`.
pub fn try_acquire(data_dir: &Path) -> std::io::Result<LockAttempt> {
    getter_core::private_dirs::create_dir_all(data_dir)?;
    let path = lock_path(data_dir);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)?;
    match file.try_lock() {
        Ok(()) => Ok(LockAttempt::Acquired(InstanceLock { file })),
        Err(std::fs::TryLockError::WouldBlock) => Ok(LockAttempt::Held),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

/// Returns true when no live process holds the lock (used for stale sockets).
pub fn is_held(data_dir: &Path) -> std::io::Result<bool> {
    match try_acquire(data_dir)? {
        LockAttempt::Acquired(lock) => {
            drop(lock);
            Ok(false)
        }
        LockAttempt::Held => Ok(true),
    }
}

impl InstanceLock {
    /// Record diagnostics in the lock file (kept open, never recreated).
    pub fn write_owner(&mut self, mode: &str, endpoint: &str) -> std::io::Result<()> {
        let body = json!({
            "pid": std::process::id(),
            "mode": mode,
            "endpoint": endpoint,
        })
        .to_string();
        self.file.set_len(0)?;
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(body.as_bytes())?;
        self.file.write_all(b"\n")?;
        self.file.flush()
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Read the diagnostic owner record, if readable.
pub fn read_owner(data_dir: &Path) -> Option<Value> {
    let text = std::fs::read_to_string(lock_path(data_dir)).ok()?;
    serde_json::from_str(text.trim()).ok()
}
