//! Delta downloads with `.zsync` control files.
//!
//! A `.zsync` file lists block checksums of a target file. When an older
//! version of the same file is available locally (the seed), the blocks that
//! did not change are copied from it and only the missing blocks are fetched
//! with HTTP range requests. The result is verified against the SHA-1 stored
//! in the control file; callers still run their own integrity checks (for
//! example SHA-256) on the finished file.
//!
//! The transfer itself uses the `zsync-rs` crate, a pure Rust implementation
//! of the zsync format used by AppImage update information.

use std::path::Path;

use zsync_rs::{HttpClient, ZsyncAssembly};

/// Result of a successful delta download.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeltaDownload {
    /// Size of the finished file in bytes.
    pub size_bytes: u64,
    /// Bytes fetched over the network (missing blocks only).
    pub downloaded_bytes: u64,
}

/// Returns the `.zsync` URL that belongs to an asset URL, if the asset name
/// suggests one: `<asset>.zsync` next to the asset.
pub fn sibling_zsync_url(asset_url: &str) -> Option<String> {
    let (base, suffix) = match asset_url.find(['?', '#']) {
        Some(index) => (&asset_url[..index], &asset_url[index..]),
        None => (asset_url, ""),
    };
    if base.is_empty() || base.ends_with('/') {
        return None;
    }
    Some(format!("{base}.zsync{suffix}"))
}

/// Builds a `.zsync` file for `target` with the given block size.
#[cfg(test)]
pub fn write_control_file(target: &Path, control: &Path, block_size: usize) -> Result<(), String> {
    let mut input = std::fs::File::open(target).map_err(|e| e.to_string())?;
    let name = target
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let file = ZsyncAssemblyControl::generate(&mut input, &name, &name, Some(block_size))
        .map_err(|e| e.to_string())?;
    let mut out = std::fs::File::create(control).map_err(|e| e.to_string())?;
    file.write(&mut out).map_err(|e| e.to_string())
}

#[cfg(test)]
use zsync_rs::ControlFile as ZsyncAssemblyControl;

/// Reconstructs the file described by `zsync_url` into `output`, reusing
/// blocks from `seed` when possible.
///
/// `output` must not be the seed file. On error nothing is left at `output`.
pub fn delta_download(
    data_dir: &Path,
    zsync_url: &str,
    seed: Option<&Path>,
    output: &Path,
) -> Result<DeltaDownload, String> {
    let agent = crate::http_agent::getter_http_agent_for_data_dir(
        data_dir,
        Some(std::time::Duration::from_secs(120)),
    )
    .map_err(|e| format!("HTTP client configuration error: {e}"))?;
    let client = HttpClient::with_agent(agent);
    let result = (|| {
        let mut assembly = ZsyncAssembly::from_url_with_client(zsync_url, output, client)
            .map_err(|e| format!("cannot read {zsync_url}: {e}"))?;
        if let Some(seed) = seed {
            if seed.is_file() {
                assembly
                    .submit_source_file(seed)
                    .map_err(|e| format!("cannot scan {}: {e}", seed.display()))?;
            }
        }
        let mut downloaded_bytes = 0u64;
        loop {
            let before = assembly.block_stats().0;
            let fetched_blocks = assembly
                .download_missing_blocks()
                .map_err(|e| format!("zsync download failed: {e}"))?;
            let after = assembly.block_stats().0;
            downloaded_bytes += (fetched_blocks as u64) * assembly.blocksize() as u64;
            if assembly.is_complete() {
                break;
            }
            if after <= before {
                return Err("zsync download made no progress".to_owned());
            }
        }
        assembly
            .complete()
            .map_err(|e| format!("zsync verification failed: {e}"))?;
        Ok(downloaded_bytes)
    })();
    if let Err(err) = result {
        let _ = std::fs::remove_file(output);
        let mut tmp = output.as_os_str().to_owned();
        tmp.push(".zsync-tmp");
        let _ = std::fs::remove_file(std::path::PathBuf::from(tmp));
        return Err(err);
    }
    let downloaded_bytes = result.unwrap_or(0);
    let size_bytes = std::fs::metadata(output).map(|m| m.len()).unwrap_or(0);
    Ok(DeltaDownload {
        size_bytes,
        downloaded_bytes,
    })
}

/// Finds a local AppImage to seed a delta download of `file_name`.
///
/// Candidates, in order: the AppImage this process runs from (`$APPIMAGE`),
/// the per-user installed UpgradeAll copy, and tracked AppImages. A
/// candidate is used when its file name matches `file_name`, or, for
/// UpgradeAll's own `UpgradeAll-<arch>.AppImage`, when it is an UpgradeAll
/// AppImage for the same architecture stored under another name.
pub fn find_appimage_seed(data_dir: &Path, file_name: &str) -> Option<std::path::PathBuf> {
    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
    if let Some(appimage) = std::env::var_os("APPIMAGE") {
        candidates.push(appimage.into());
    }
    if let Some(data_home) = std::env::var_os("XDG_DATA_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".local/share"))
        })
    {
        if let Ok(entries) = std::fs::read_dir(data_home.join("upgradeall")) {
            for entry in entries.flatten() {
                candidates.push(entry.path());
            }
        }
    }
    if let Ok(text) = std::fs::read_to_string(data_dir.join("appimages.json")) {
        if let Ok(store) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(list) = store.get("appimages").and_then(|v| v.as_array()) {
                for item in list {
                    if let Some(path) = item.get("path").and_then(|v| v.as_str()) {
                        candidates.push(path.into());
                    }
                }
            }
        }
    }
    let wanted = file_name.to_ascii_lowercase();
    let upgradeall_arch = wanted
        .strip_prefix("upgradeall-")
        .and_then(|rest| rest.strip_suffix(".appimage"))
        .map(str::to_owned);
    candidates.into_iter().find(|path| {
        if !path.is_file() {
            return false;
        }
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if name == wanted {
            return true;
        }
        match &upgradeall_arch {
            Some(arch) => {
                name.ends_with(".appimage")
                    && name.contains("upgradeall")
                    && name.contains(arch.as_str())
            }
            None => false,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    /// Serves `files` from memory with HTTP Range support and records the
    /// number of body bytes sent for each requested path.
    type ServedLog = Arc<Mutex<Vec<(String, u64)>>>;

    fn serve(files: Vec<(String, Vec<u8>)>) -> (String, ServedLog, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let log = Arc::new(Mutex::new(Vec::new()));
        let log2 = log.clone();
        let handle = std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { break };
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while !buf.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => buf.push(byte[0]),
                    }
                }
                let request = String::from_utf8_lossy(&buf).into_owned();
                if request.starts_with("STOP") {
                    break;
                }
                let mut lines = request.lines();
                let path = lines
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .trim_start_matches('/')
                    .to_owned();
                let range = request.lines().find_map(|l| {
                    let lower = l.to_ascii_lowercase();
                    lower
                        .strip_prefix("range: bytes=")
                        .map(|r| r.trim().to_owned())
                });
                let Some((_, body)) = files.iter().find(|(name, _)| *name == path) else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                    continue;
                };
                let (status, slice): (&str, Vec<u8>) = match range {
                    Some(spec) => {
                        let mut total = Vec::new();
                        for part in spec.split(',') {
                            let (start, end) = part.trim().split_once('-').unwrap();
                            let start: usize = start.parse().unwrap();
                            let end: usize = if end.is_empty() {
                                body.len() - 1
                            } else {
                                end.parse::<usize>().unwrap().min(body.len() - 1)
                            };
                            total.extend_from_slice(&body[start..=end]);
                        }
                        ("206 Partial Content", total)
                    }
                    None => ("200 OK", body.clone()),
                };
                log2.lock()
                    .unwrap()
                    .push((path.clone(), slice.len() as u64));
                let header = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nAccept-Ranges: bytes\r\nConnection: close\r\n\r\n",
                    slice.len()
                );
                let _ = stream.write_all(header.as_bytes());
                let _ = stream.write_all(&slice);
            }
        });
        (base, log, handle)
    }

    fn stop(base: &str, handle: std::thread::JoinHandle<()>) {
        if let Ok(mut s) = std::net::TcpStream::connect(base.trim_start_matches("http://")) {
            let _ = s.write_all(b"STOP\r\n\r\n");
        }
        let _ = handle.join();
    }

    fn pseudo_random(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed;
        (0..len)
            .map(|_| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                (state >> 33) as u8
            })
            .collect()
    }

    #[test]
    fn delta_download_reuses_seed_blocks_and_matches_target() {
        let dir = tempfile::tempdir().unwrap();
        let old = pseudo_random(400_000, 7);
        let mut new = old.clone();
        // Change ~5% in the middle and append a little.
        for b in new.iter_mut().skip(200_000).take(20_000) {
            *b ^= 0x5a;
        }
        new.extend(pseudo_random(4_000, 9));
        let target = dir.path().join("App-x86_64.AppImage");
        std::fs::write(&target, &new).unwrap();
        let control = dir.path().join("App-x86_64.AppImage.zsync");
        write_control_file(&target, &control, 2048).unwrap();
        let seed = dir.path().join("old.AppImage");
        std::fs::write(&seed, &old).unwrap();

        let (base, log, handle) = serve(vec![
            (
                "App-x86_64.AppImage.zsync".to_owned(),
                std::fs::read(&control).unwrap(),
            ),
            ("App-x86_64.AppImage".to_owned(), new.clone()),
        ]);
        let out = dir.path().join("out.AppImage");
        let result = delta_download(
            dir.path(),
            &format!("{base}/App-x86_64.AppImage.zsync"),
            Some(&seed),
            &out,
        )
        .unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), new);
        let served: u64 = log
            .lock()
            .unwrap()
            .iter()
            .filter(|(p, _)| p == "App-x86_64.AppImage")
            .map(|(_, n)| *n)
            .sum();
        assert!(
            served < (new.len() as u64) / 2,
            "expected a delta download, served {served} of {} bytes (reported {})",
            new.len(),
            result.downloaded_bytes
        );

        // Without a seed the whole file is fetched, and still verified.
        let out2 = dir.path().join("out2.AppImage");
        delta_download(
            dir.path(),
            &format!("{base}/App-x86_64.AppImage.zsync"),
            None,
            &out2,
        )
        .unwrap();
        assert_eq!(std::fs::read(&out2).unwrap(), new);

        // Missing control file is an error and leaves no output.
        let out3 = dir.path().join("out3.AppImage");
        assert!(delta_download(
            dir.path(),
            &format!("{base}/missing.zsync"),
            Some(&seed),
            &out3
        )
        .is_err());
        assert!(!out3.exists());
        stop(&base, handle);
    }

    #[test]
    fn sibling_url_keeps_query_strings() {
        assert_eq!(
            sibling_zsync_url("https://example.com/a/App.AppImage").as_deref(),
            Some("https://example.com/a/App.AppImage.zsync")
        );
        assert_eq!(
            sibling_zsync_url("https://example.com/a/App.AppImage?x=1").as_deref(),
            Some("https://example.com/a/App.AppImage.zsync?x=1")
        );
    }
}
