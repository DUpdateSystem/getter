//! 3-layer download integrity verification for runtime downloads.
//!
//! - Layer 1: Upstream checksum & HTTP response integrity
//!   (explicit SHA-256 from Manifest / GitHub `asset.digest` / F-Droid,
//!   best-effort companion `.sha256` / `SHA256SUMS` sidecars,
//!   HTTP `Repr-Digest` / `Digest` / `Content-MD5`, and strict byte-length match).
//! - Layer 2: Mandatory format & structural integrity verification on the
//!   assembled `.part` file before atomic rename (rejects 0-byte files,
//!   HTML/XML error/login pages masquerading as binaries, and truncated or
//!   structurally corrupt APK/ZIP/AppImage/EXE/MSI/GZ/XZ/7z/DEB/RPM files).
//! - Layer 3: Enforced by `download.rs` which quarantines/deletes corrupt
//!   `.part` and `.part.meta` files before falling back to the next mirror
//!   or surfacing `download.integrity_failed`.

use base64::Engine;
use md5::{Digest as _, Md5};
use sha2::Sha256;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Maximum bytes read when fetching a companion checksum sidecar file.
pub const MAX_CHECKSUM_SIDECAR_BYTES: usize = 256 * 1024;

/// Result of hashing and verifying a completed `.part` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDownloadFile {
    pub size_bytes: u64,
    pub sha256: String,
}

/// HTTP response integrity headers captured during the download.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpIntegrityHeaders {
    pub status: u16,
    pub content_type: Option<String>,
    pub repr_digest: Option<String>,
    pub digest: Option<String>,
    pub content_md5: Option<String>,
}

/// Normalizes a 64-character hex SHA-256 digest (optionally prefixed with
/// `sha256:`) to lowercase hex.
pub fn normalize_sha256_hex(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("sha256:")
        .or_else(|| trimmed.strip_prefix("SHA256:"))
        .unwrap_or(trimmed);
    if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(hex.to_ascii_lowercase())
    } else {
        None
    }
}

/// Returns `true` when a checksum URL refers to a single-file sidecar such as
/// `app.apk.sha256` or `app.apk.sha256sum`, as opposed to a multi-file manifest
/// such as `SHA256SUMS`.
pub fn is_single_file_checksum_url(url: &str) -> bool {
    let path = url.split(['?', '#']).next().unwrap_or(url);
    let lower = path.to_ascii_lowercase();
    lower.ends_with(".sha256") || lower.ends_with(".sha256sum") || lower.ends_with(".sha256.txt")
}

/// Parses a SHA-256 digest for `file_name` from a companion checksum file.
///
/// Supports:
/// - GNU/coreutils lines: `<hex>  <filename>`, `<hex> *<filename>`, `<hex> <filename>`
/// - BSD lines: `SHA256 (<filename>) = <hex>`
/// - Bare single-file sidecars: `<hex>` or `sha256:<hex>` (when
///   `is_single_file_sidecar` is `true` or the file contains a single bare hex token)
pub fn parse_sha256_checksum_text(
    text: &str,
    file_name: &str,
    is_single_file_sidecar: bool,
) -> Option<String> {
    let target = file_name.trim();
    if target.is_empty() {
        return None;
    }
    let target_basename = basename_of(target);
    let mut basename_match: Option<String> = None;
    let mut non_comment_lines: Vec<&str> = Vec::new();

    for raw_line in text.lines() {
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        non_comment_lines.push(line);

        // BSD format: SHA256 (filename) = <hex>
        if let Some(rest) = line
            .strip_prefix("SHA256")
            .or_else(|| line.strip_prefix("sha256"))
            .map(str::trim_start)
        {
            if let Some(after_open) = rest.strip_prefix('(') {
                if let Some((entry_name, after_close)) = after_open.split_once(')') {
                    if let Some(hex_part) = after_close.trim_start().strip_prefix('=') {
                        if let Some(hex) = normalize_sha256_hex(hex_part) {
                            let cleaned = clean_checksum_entry_name(entry_name);
                            if cleaned.eq_ignore_ascii_case(target) {
                                return Some(hex);
                            }
                            if basename_match.is_none()
                                && basename_of(cleaned).eq_ignore_ascii_case(target_basename)
                            {
                                basename_match = Some(hex);
                            }
                        }
                    }
                }
            }
        }

        // GNU/coreutils format: <hex> [ |*]<filename>
        let mut parts = line.splitn(2, char::is_whitespace);
        if let (Some(first), Some(rest)) = (parts.next(), parts.next()) {
            if let Some(hex) = normalize_sha256_hex(first) {
                let entry_name = clean_checksum_entry_name(rest);
                if entry_name.eq_ignore_ascii_case(target) {
                    return Some(hex);
                }
                if basename_match.is_none()
                    && basename_of(entry_name).eq_ignore_ascii_case(target_basename)
                {
                    basename_match = Some(hex);
                }
            }
        }
    }

    if basename_match.is_some() {
        return basename_match;
    }

    // Bare single-file sidecar: single non-comment line containing only a 64-hex digest.
    if non_comment_lines.len() == 1 {
        let only = non_comment_lines[0];
        if let Some(hex) = normalize_sha256_hex(only) {
            return Some(hex);
        }
        if is_single_file_sidecar {
            // Some sidecars contain "<hex>  <other-name>" where the single-file sidecar
            // was explicitly named "<asset>.sha256".
            if let Some(first) = only.split_whitespace().next() {
                if let Some(hex) = normalize_sha256_hex(first) {
                    return Some(hex);
                }
            }
        }
    }

    None
}

fn clean_checksum_entry_name(raw: &str) -> &str {
    let trimmed = raw.trim();
    let no_mode = trimmed.strip_prefix('*').unwrap_or(trimmed).trim();
    no_mode
        .strip_prefix("./")
        .or_else(|| no_mode.strip_prefix(".\\"))
        .unwrap_or(no_mode)
}

fn basename_of(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Parses an RFC 9530 `Repr-Digest` header for a `sha-256=:base64:` entry.
pub fn parse_repr_digest_sha256(header: &str) -> Option<String> {
    for item in header.split(',') {
        let Some((algo, value)) = item.split_once('=') else {
            continue;
        };
        let algo = algo.trim().to_ascii_lowercase();
        if algo != "sha-256" && algo != "sha256" {
            continue;
        }
        let value = value.trim();
        let b64 = value
            .strip_prefix(':')
            .and_then(|s| s.strip_suffix(':'))
            .unwrap_or(value)
            .trim();
        if let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64) {
            if bytes.len() == 32 {
                return Some(getter_core::hex_lower(bytes));
            }
        }
    }
    None
}

/// Parses a legacy RFC 3230 `Digest` header (e.g. `SHA-256=<base64>`).
pub fn parse_legacy_digest_sha256(header: &str) -> Option<String> {
    parse_repr_digest_sha256(header)
}

/// Parses a base64-encoded 16-byte `Content-MD5` header.
pub fn parse_content_md5(header: &str) -> Option<[u8; 16]> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(header.trim())
        .ok()?;
    let arr: [u8; 16] = bytes.try_into().ok()?;
    Some(arr)
}

/// Hashes `path` in a single streaming pass (computing SHA-256 and optionally MD5)
/// after calling `sync_all()`.
pub fn hash_file(
    path: &Path,
    compute_md5: bool,
) -> std::io::Result<(u64, String, Option<[u8; 16]>)> {
    // Windows FlushFileBuffers requires a handle opened with write access;
    // a read-only File::open fails sync_all with "Access is denied" (os error 5).
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    file.sync_all()?;
    let mut sha_hasher = Sha256::new();
    let mut md5_hasher = compute_md5.then(Md5::new);
    let mut size_bytes = 0u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        sha_hasher.update(&buffer[..read]);
        if let Some(hasher) = md5_hasher.as_mut() {
            hasher.update(&buffer[..read]);
        }
        size_bytes += read as u64;
    }
    let sha256 = getter_core::hex_lower(sha_hasher.finalize());
    let md5_bytes = md5_hasher.map(|h| {
        let digest = h.finalize();
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest);
        out
    });
    Ok((size_bytes, sha256, md5_bytes))
}

/// Runs Layer 1 (upstream/HTTP checksum verification) and Layer 2 (format &
/// structural integrity verification) on `partial_path` BEFORE atomic rename.
pub fn verify_downloaded_file(
    partial_path: &Path,
    file_name: &str,
    headers: &HttpIntegrityHeaders,
    expected_sha256: Option<&str>,
) -> Result<VerifiedDownloadFile, String> {
    // Only validate Content-MD5 on full (HTTP 200) responses; on 206 partial
    // responses Content-MD5 applies only to the partial slice, not the full file.
    let expected_md5 = if headers.status == 200 || headers.status == 0 {
        headers.content_md5.as_deref().and_then(parse_content_md5)
    } else {
        None
    };

    let (size_bytes, actual_sha256, actual_md5) =
        hash_file(partial_path, expected_md5.is_some())
            .map_err(|err| format!("failed to read downloaded file for verification: {err}"))?;

    if size_bytes == 0 {
        return Err("downloaded file is empty (0 bytes)".to_owned());
    }

    // Layer 1a: Explicit upstream SHA-256 (Manifest, GitHub asset.digest, F-Droid, or sidecar).
    if let Some(expected_raw) = expected_sha256 {
        if let Some(expected) = normalize_sha256_hex(expected_raw) {
            if actual_sha256 != expected {
                return Err(format!(
                    "SHA-256 digest mismatch: expected {expected}, got {actual_sha256}"
                ));
            }
        }
    }

    // Layer 1b: HTTP Repr-Digest / Digest SHA-256 header.
    let header_sha256 = headers
        .repr_digest
        .as_deref()
        .and_then(parse_repr_digest_sha256)
        .or_else(|| {
            if headers.status == 200 || headers.status == 0 {
                headers
                    .digest
                    .as_deref()
                    .and_then(parse_legacy_digest_sha256)
            } else {
                None
            }
        });
    if let Some(expected_hdr_sha256) = header_sha256 {
        if actual_sha256 != expected_hdr_sha256 {
            return Err(format!(
                "HTTP Repr-Digest/Digest SHA-256 mismatch: expected {expected_hdr_sha256}, got {actual_sha256}"
            ));
        }
    }

    // Layer 1c: HTTP Content-MD5 header (full responses).
    if let (Some(expected), Some(actual)) = (expected_md5, actual_md5) {
        if actual != expected {
            return Err(format!(
                "HTTP Content-MD5 mismatch: expected {}, got {}",
                getter_core::hex_lower(expected),
                getter_core::hex_lower(actual)
            ));
        }
    }

    // Layer 2: Mandatory format & structural integrity verification.
    verify_file_format(
        partial_path,
        file_name,
        size_bytes,
        headers.content_type.as_deref(),
    )?;

    Ok(VerifiedDownloadFile {
        size_bytes,
        sha256: actual_sha256,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KnownBinaryFormat {
    Apk,
    ZipLike,
    AppImage,
    Exe,
    Msi,
    Gzip,
    Xz,
    SevenZip,
    Deb,
    Rpm,
}

fn classify_binary_format(file_name: &str) -> Option<KnownBinaryFormat> {
    let lower = file_name.trim().to_ascii_lowercase();
    if lower.ends_with(".apk") {
        Some(KnownBinaryFormat::Apk)
    } else if lower.ends_with(".apks") || lower.ends_with(".xapk") || lower.ends_with(".zip") {
        Some(KnownBinaryFormat::ZipLike)
    } else if lower.ends_with(".appimage") {
        Some(KnownBinaryFormat::AppImage)
    } else if lower.ends_with(".exe") {
        Some(KnownBinaryFormat::Exe)
    } else if lower.ends_with(".msi") {
        Some(KnownBinaryFormat::Msi)
    } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") || lower.ends_with(".gz") {
        Some(KnownBinaryFormat::Gzip)
    } else if lower.ends_with(".tar.xz") || lower.ends_with(".txz") || lower.ends_with(".xz") {
        Some(KnownBinaryFormat::Xz)
    } else if lower.ends_with(".7z") {
        Some(KnownBinaryFormat::SevenZip)
    } else if lower.ends_with(".deb") {
        Some(KnownBinaryFormat::Deb)
    } else if lower.ends_with(".rpm") {
        Some(KnownBinaryFormat::Rpm)
    } else {
        None
    }
}

fn looks_like_html_or_xml(prefix: &[u8]) -> bool {
    let stripped = prefix.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(prefix);
    let trimmed = stripped
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map(|idx| &stripped[idx..])
        .unwrap_or(&[]);
    let head = String::from_utf8_lossy(&trimmed[..trimmed.len().min(64)]).to_ascii_lowercase();
    head.starts_with("<!doctype html")
        || head.starts_with("<html")
        || head.starts_with("<head")
        || head.starts_with("<body")
        || head.starts_with("<script")
        || head.starts_with("<?xml")
}

/// Layer 2 structural & magic-byte verification for known binary/archive formats.
pub fn verify_file_format(
    path: &Path,
    file_name: &str,
    size_bytes: u64,
    content_type: Option<&str>,
) -> Result<(), String> {
    if size_bytes == 0 {
        return Err("downloaded file is empty (0 bytes)".to_owned());
    }
    let Some(format) = classify_binary_format(file_name) else {
        return Ok(());
    };

    let mut file = File::open(path)
        .map_err(|err| format!("failed to open downloaded file for format check: {err}"))?;
    let mut header = [0u8; 512];
    let n = file
        .read(&mut header)
        .map_err(|err| format!("failed to read downloaded file header: {err}"))?;
    let prefix = &header[..n];

    if looks_like_html_or_xml(prefix) {
        return Err(format!(
            "downloaded file '{file_name}' appears to be an HTML/XML page instead of a binary artifact"
        ));
    }

    let is_html_content_type = content_type
        .map(|ct| ct.trim().to_ascii_lowercase().starts_with("text/html"))
        .unwrap_or(false);

    match format {
        KnownBinaryFormat::Apk | KnownBinaryFormat::ZipLike => {
            let has_zip_magic = prefix.len() >= 4
                && matches!(
                    &prefix[..4],
                    [0x50, 0x4B, 0x03, 0x04] | [0x50, 0x4B, 0x05, 0x06] | [0x50, 0x4B, 0x07, 0x08]
                );
            if !has_zip_magic {
                if is_html_content_type {
                    return Err(format!(
                        "downloaded file '{file_name}' has Content-Type text/html and is not a valid ZIP/APK archive"
                    ));
                }
                return Err(format!(
                    "downloaded file '{file_name}' is not a valid ZIP archive (invalid magic bytes)"
                ));
            }
            file.seek(SeekFrom::Start(0))
                .map_err(|err| format!("failed to rewind archive for verification: {err}"))?;
            let mut archive = zip::ZipArchive::new(file).map_err(|err| {
                format!("downloaded archive '{file_name}' is corrupt or truncated: {err}")
            })?;
            if archive.is_empty() {
                return Err(format!("downloaded archive '{file_name}' has no entries"));
            }
            if format == KnownBinaryFormat::Apk {
                let mut manifest = archive.by_name("AndroidManifest.xml").map_err(|_| {
                    format!("downloaded APK '{file_name}' is missing required AndroidManifest.xml")
                })?;
                let mut sink = Vec::new();
                manifest.read_to_end(&mut sink).map_err(|err| {
                    format!(
                        "downloaded APK '{file_name}' has unreadable AndroidManifest.xml: {err}"
                    )
                })?;
                if sink.is_empty() {
                    return Err(format!(
                        "downloaded APK '{file_name}' has an empty AndroidManifest.xml"
                    ));
                }
            }
        }
        KnownBinaryFormat::AppImage => {
            if size_bytes < 64 || prefix.len() < 4 || &prefix[..4] != b"\x7fELF" {
                return Err(format!(
                    "downloaded AppImage '{file_name}' is not a valid ELF binary"
                ));
            }
        }
        KnownBinaryFormat::Exe => {
            if size_bytes < 64 || prefix.len() < 2 || &prefix[..2] != b"MZ" {
                return Err(format!(
                    "downloaded executable '{file_name}' is not a valid PE/MZ binary"
                ));
            }
        }
        KnownBinaryFormat::Msi => {
            const OLE_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
            if size_bytes < 512 || prefix.len() < 8 || prefix[..8] != OLE_MAGIC {
                return Err(format!(
                    "downloaded installer '{file_name}' is not a valid MSI/OLE package"
                ));
            }
        }
        KnownBinaryFormat::Gzip => {
            if size_bytes < 18 || prefix.len() < 2 || prefix[..2] != [0x1F, 0x8B] {
                return Err(format!(
                    "downloaded gzip archive '{file_name}' is corrupt or truncated"
                ));
            }
        }
        KnownBinaryFormat::Xz => {
            const XZ_MAGIC: [u8; 6] = [0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00];
            if size_bytes < 32 || prefix.len() < 6 || prefix[..6] != XZ_MAGIC {
                return Err(format!(
                    "downloaded XZ archive '{file_name}' has invalid header magic"
                ));
            }
            // XZ streams end with a 12-byte footer whose last two bytes are "YZ" (0x59, 0x5A).
            file.seek(SeekFrom::End(-2))
                .map_err(|err| format!("failed to inspect XZ footer: {err}"))?;
            let mut footer = [0u8; 2];
            file.read_exact(&mut footer)
                .map_err(|err| format!("failed to read XZ footer: {err}"))?;
            if footer != [0x59, 0x5A] {
                return Err(format!(
                    "downloaded XZ archive '{file_name}' is truncated (missing XZ stream footer)"
                ));
            }
        }
        KnownBinaryFormat::SevenZip => {
            const SEVEN_Z_MAGIC: [u8; 6] = [0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C];
            if size_bytes < 32 || prefix.len() < 6 || prefix[..6] != SEVEN_Z_MAGIC {
                return Err(format!(
                    "downloaded 7z archive '{file_name}' is not a valid 7-Zip archive"
                ));
            }
        }
        KnownBinaryFormat::Deb => {
            if size_bytes < 8 || prefix.len() < 8 || &prefix[..8] != b"!<arch>\n" {
                return Err(format!(
                    "downloaded Debian package '{file_name}' is not a valid ar/.deb archive"
                ));
            }
        }
        KnownBinaryFormat::Rpm => {
            const RPM_MAGIC: [u8; 4] = [0xED, 0xAB, 0xEE, 0xDB];
            if size_bytes < 96 || prefix.len() < 4 || prefix[..4] != RPM_MAGIC {
                return Err(format!(
                    "downloaded RPM package '{file_name}' is not a valid RPM archive"
                ));
            }
        }
    }

    Ok(())
}

/// Returns true when `path` is a readable ZIP archive that contains a
/// non-empty `AndroidManifest.xml`, i.e. looks like an Android APK by content.
pub fn file_content_is_android_apk(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let Ok(mut archive) = zip::ZipArchive::new(file) else {
        return false;
    };
    let Ok(mut manifest) = archive.by_name("AndroidManifest.xml") else {
        return false;
    };
    let mut sink = Vec::new();
    manifest.read_to_end(&mut sink).is_ok() && !sink.is_empty()
}

/// Returns true when `path` is a readable ZIP archive that contains a
/// `module.prop` entry, i.e. looks like a Magisk/KernelSU/APatch module by
/// content (the old app's checkIsMagiskModule, without its .zip-name limit).
pub fn file_content_is_magisk_module(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let Ok(mut archive) = zip::ZipArchive::new(file) else {
        return false;
    };
    let found = archive.by_name("module.prop").is_ok();
    found
}

/// True when the file name carries no extension at all (e.g. "HopToDesk").
pub fn file_name_has_no_extension(file_name: &str) -> bool {
    let base = file_name
        .trim()
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or_default();
    match base.rsplit_once('.') {
        None => true,
        Some((stem, ext)) => {
            stem.is_empty()
                || ext.is_empty()
                || !ext.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                || !ext.chars().all(|c| c.is_ascii_alphanumeric())
        }
    }
}
