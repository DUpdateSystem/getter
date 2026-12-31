//! Pure-Rust decompression and tar extraction helpers for package databases.
//!
//! Supports uncompressed, gzip (`.gz`), zstd (`.zst`), and xz/lzma (`.xz`)
//! streams detected by magic bytes, using 100% pure-Rust crates that cross-compile
//! cleanly across Linux, Android, Windows, and macOS.

use flate2::read::MultiGzDecoder;
use std::io::{Cursor, Read};

/// Decompresses `bytes` based on magic bytes (gzip, zstd, xz), or returns
/// `bytes` unchanged if uncompressed.
pub fn decompress_auto(bytes: &[u8]) -> Result<Vec<u8>, String> {
    if bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b {
        // Alpine APKINDEX files concatenate a signature gzip stream and an index gzip stream.
        let mut decoder = MultiGzDecoder::new(Cursor::new(bytes));
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|err| format!("gzip decompression failed: {err}"))?;
        return Ok(out);
    }
    if bytes.len() >= 4
        && bytes[0] == 0x28
        && bytes[1] == 0xb5
        && bytes[2] == 0x2f
        && bytes[3] == 0xfd
    {
        let mut decoder = ruzstd::decoding::StreamingDecoder::new(Cursor::new(bytes))
            .map_err(|err| format!("zstd decoder init failed: {err}"))?;
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|err| format!("zstd decompression failed: {err}"))?;
        return Ok(out);
    }
    if bytes.len() >= 6
        && bytes[0] == 0xfd
        && bytes[1] == 0x37
        && bytes[2] == 0x7a
        && bytes[3] == 0x58
        && bytes[4] == 0x5a
        && bytes[5] == 0x00
    {
        let mut reader = Cursor::new(bytes);
        let mut out = Vec::new();
        lzma_rs::xz_decompress(&mut reader, &mut out)
            .map_err(|err| format!("xz decompression failed: {err}"))?;
        return Ok(out);
    }
    Ok(bytes.to_vec())
}

/// Reads a (possibly compressed) tar archive from `bytes` and invokes `visitor`
/// for every regular file entry `(path, file_bytes)`.
pub fn visit_tar_entries<F>(bytes: &[u8], mut visitor: F) -> Result<(), String>
where
    F: FnMut(&str, &[u8]),
{
    let raw = decompress_auto(bytes)?;
    let mut archive = tar::Archive::new(Cursor::new(raw));
    let entries = archive
        .entries()
        .map_err(|err| format!("failed to read tar entries: {err}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|err| format!("invalid tar entry: {err}"))?;
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry
            .path()
            .map_err(|err| format!("invalid tar entry path: {err}"))?
            .to_string_lossy()
            .into_owned();
        let mut buf = Vec::new();
        entry
            .read_to_end(&mut buf)
            .map_err(|err| format!("failed reading tar entry '{path}': {err}"))?;
        visitor(&path, &buf);
    }
    Ok(())
}
