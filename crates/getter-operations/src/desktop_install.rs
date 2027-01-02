//! Desktop portable archive installation and managed-installation detection.
//!
//! Implements the desktop install policy:
//! - If an existing target is managed by an external package manager (Scoop,
//!   Homebrew, Nix, Chocolatey, or OS system package manager), getter refuses
//!   to overwrite it and reports the owning manager so upgrades stay with that
//!   package manager.
//! - For manual / portable archive installs (\`.zip\`, \`.tar.gz\`, \`.tgz\`,
//!   \`.tar.xz\`, \`.txz\`, \`.tar.zst\`), getter extracts into a staging
//!   directory with strict path-traversal checks, atomically replaces the
//!   target directory, sets executable bits on declared binaries, and records a
//!   \`.getter-installed.json\` receipt alongside the VDB manifest refresh.

use getter_core::{PackageId, PortableArchiveInstaller};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Cursor, Read};
use std::path::{Component, Path, PathBuf};

pub const PORTABLE_RECEIPT_FILE: &str = ".getter-installed.json";

/// External package manager that owns an existing installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ManagedInstallOwner {
    Scoop,
    Homebrew,
    Nix,
    Chocolatey,
    SystemPackageManager,
}

impl ManagedInstallOwner {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Scoop => "scoop",
            Self::Homebrew => "homebrew",
            Self::Nix => "nix",
            Self::Chocolatey => "chocolatey",
            Self::SystemPackageManager => "system_package_manager",
        }
    }
}

impl fmt::Display for ManagedInstallOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Receipt written inside a getter-managed portable installation directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortableInstallReceipt {
    pub package_id: String,
    pub version: String,
    pub archive_file_name: String,
    pub install_dir: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub binaries: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recommended_managers: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum DesktopInstallError {
    #[error("installation at '{path}' is managed by {manager}; upgrade it via {manager} instead")]
    ManagedByPackageManager {
        manager: ManagedInstallOwner,
        path: String,
    },
    #[error("portable archive installer requires an artifact, but none was matched: {0}")]
    ArtifactSelection(String),
    #[error("unsupported archive format for '{0}'")]
    UnsupportedArchiveFormat(String),
    #[error("archive entry '{0}' escapes the extraction root")]
    PathTraversal(String),
    #[error("archive extraction failed: {0}")]
    Archive(String),
    #[error("filesystem error during portable install: {0}")]
    Io(#[from] io::Error),
}

/// Inspects path (an install directory or executable file) for ownership by
/// an external package manager.
///
/// Checks both explicit lock markers (such as .scoop.managed.lock and
/// .nix.managed.lock used by xz-dev/pi and similar projects) and canonical
/// package-manager installation prefixes.
pub fn detect_managed_install(path: &Path) -> Option<ManagedInstallOwner> {
    // 1. Explicit managed-install lock markers in the directory or beside the file.
    let dir = if path.is_dir() {
        Some(path)
    } else {
        path.parent()
    };
    if let Some(d) = dir {
        if d.join(".scoop.managed.lock").exists() {
            return Some(ManagedInstallOwner::Scoop);
        }
        if d.join(".nix.managed.lock").exists() {
            return Some(ManagedInstallOwner::Nix);
        }
    }

    // 2. Check both the raw path and canonicalized target (for symlinks into
    //    /nix/store, Homebrew Cellar, Scoop shims, etc.).
    if let Some(owner) = classify_managed_path(path) {
        return Some(owner);
    }
    if let Ok(canonical) = fs::canonicalize(path) {
        if let Some(owner) = classify_managed_path(&canonical) {
            return Some(owner);
        }
    }
    None
}

fn classify_managed_path(path: &Path) -> Option<ManagedInstallOwner> {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();

    if lower.starts_with("/nix/store/")
        || lower.contains("/.nix-profile/")
        || lower.contains("/nix/var/nix/profiles/")
    {
        return Some(ManagedInstallOwner::Nix);
    }
    if lower.starts_with("/opt/homebrew/")
        || lower.starts_with("/usr/local/cellar/")
        || lower.starts_with("/usr/local/caskroom/")
        || lower.starts_with("/home/linuxbrew/.linuxbrew/")
        || lower.contains("/.linuxbrew/")
    {
        return Some(ManagedInstallOwner::Homebrew);
    }
    if lower.contains("/scoop/apps/") || lower.contains("/scoop/shims/") {
        return Some(ManagedInstallOwner::Scoop);
    }
    if lower.contains("/programdata/chocolatey/") {
        return Some(ManagedInstallOwner::Chocolatey);
    }
    if lower.starts_with("/usr/bin/")
        || lower.starts_with("/usr/sbin/")
        || lower.starts_with("/bin/")
        || lower.starts_with("/sbin/")
    {
        return Some(ManagedInstallOwner::SystemPackageManager);
    }
    None
}

/// Default getter-managed portable installation directory under data_dir.
pub fn default_portable_install_dir(data_dir: &Path, package_id: &PackageId) -> PathBuf {
    let mut dir = data_dir
        .join("var")
        .join("lib")
        .join("getter")
        .join("portable");
    for segment in package_id.to_string().split('/') {
        if !segment.is_empty() && segment != "." && segment != ".." {
            dir.push(segment);
        }
    }
    dir
}

/// Reads the .getter-installed.json receipt from install_dir, if present.
pub fn read_portable_install_receipt(install_dir: &Path) -> Option<PortableInstallReceipt> {
    let raw = fs::read_to_string(install_dir.join(PORTABLE_RECEIPT_FILE)).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Extracts archive_path into dest_dir with Zip-Slip protection, atomic
/// directory swap, binary permission setup, and receipt recording.
///
/// Refuses to overwrite if dest_dir (or an existing binary in bin_dir) is
/// owned by Scoop, Homebrew, Nix, Chocolatey, or a system package manager.
pub fn install_portable_archive(
    data_dir: &Path,
    package_id: &PackageId,
    version: &str,
    installer: &PortableArchiveInstaller,
    archive_path: &Path,
    archive_file_name: &str,
    bin_dir_override: Option<&Path>,
) -> Result<PortableInstallReceipt, DesktopInstallError> {
    let dest_dir = match installer.install_dir.as_deref() {
        Some(custom) if !custom.trim().is_empty() => PathBuf::from(custom.trim()),
        _ => default_portable_install_dir(data_dir, package_id),
    };

    if let Some(manager) = detect_managed_install(&dest_dir) {
        return Err(DesktopInstallError::ManagedByPackageManager {
            manager,
            path: dest_dir.display().to_string(),
        });
    }
    if let Some(bin_dir) = bin_dir_override {
        for bin in &installer.binaries {
            let candidate = bin_dir.join(
                Path::new(bin)
                    .file_name()
                    .unwrap_or_else(|| std::ffi::OsStr::new(bin)),
            );
            if candidate.exists() || candidate.symlink_metadata().is_ok() {
                if let Some(manager) = detect_managed_install(&candidate) {
                    return Err(DesktopInstallError::ManagedByPackageManager {
                        manager,
                        path: candidate.display().to_string(),
                    });
                }
            }
        }
    }

    let parent = dest_dir.parent().ok_or_else(|| {
        DesktopInstallError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid portable install destination '{}'",
                dest_dir.display()
            ),
        ))
    })?;
    fs::create_dir_all(parent)?;

    let stage_dir = tempfile::Builder::new()
        .prefix(".getter-stage-")
        .tempdir_in(parent)?;

    extract_archive(
        archive_path,
        archive_file_name,
        stage_dir.path(),
        installer.strip_top_dir,
    )?;

    let resolved_binaries = finalize_binaries(stage_dir.path(), &installer.binaries)?;

    let receipt = PortableInstallReceipt {
        package_id: package_id.to_string(),
        version: version.to_owned(),
        archive_file_name: archive_file_name.to_owned(),
        install_dir: dest_dir.display().to_string(),
        binaries: resolved_binaries.clone(),
        recommended_managers: installer.recommended_managers.clone(),
    };
    let receipt_json = serde_json::to_string_pretty(&receipt)
        .map_err(|e| DesktopInstallError::Archive(e.to_string()))?;
    fs::write(stage_dir.path().join(PORTABLE_RECEIPT_FILE), receipt_json)?;

    let stage_path = stage_dir.keep();
    if let Err(err) = atomic_replace_dir(&stage_path, &dest_dir) {
        let _ = fs::remove_dir_all(&stage_path);
        return Err(DesktopInstallError::Io(err));
    }

    if let Some(bin_dir) = bin_dir_override {
        link_binaries(&dest_dir, &resolved_binaries, bin_dir)?;
    }

    Ok(receipt)
}

fn atomic_replace_dir(stage_path: &Path, dest_dir: &Path) -> io::Result<()> {
    let backup = if dest_dir.exists() {
        let backup_path = dest_dir.with_file_name(format!(
            ".{}.prev-{}",
            dest_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("app"),
            std::process::id()
        ));
        if backup_path.exists() {
            fs::remove_dir_all(&backup_path)?;
        }
        fs::rename(dest_dir, &backup_path)?;
        Some(backup_path)
    } else {
        None
    };

    match fs::rename(stage_path, dest_dir) {
        Ok(()) => {
            if let Some(backup_path) = backup {
                let _ = fs::remove_dir_all(backup_path);
            }
            Ok(())
        }
        Err(err) => {
            if let Some(backup_path) = backup {
                let _ = fs::rename(&backup_path, dest_dir);
            }
            Err(err)
        }
    }
}

fn extract_archive(
    archive_path: &Path,
    archive_file_name: &str,
    dest: &Path,
    strip_top_dir: bool,
) -> Result<(), DesktopInstallError> {
    let lower = archive_file_name.to_ascii_lowercase();
    if lower.ends_with(".zip") {
        extract_zip(archive_path, dest, strip_top_dir)
    } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        let file = File::open(archive_path)?;
        let decoder = flate2::read::GzDecoder::new(file);
        extract_tar(decoder, dest, strip_top_dir)
    } else if lower.ends_with(".tar.xz") || lower.ends_with(".txz") {
        let mut raw = Vec::new();
        File::open(archive_path)?.read_to_end(&mut raw)?;
        let mut decompressed = Vec::new();
        lzma_rs::xz_decompress(&mut Cursor::new(&raw), &mut decompressed)
            .map_err(|e| DesktopInstallError::Archive(format!("xz decompress failed: {e}")))?;
        extract_tar(Cursor::new(decompressed), dest, strip_top_dir)
    } else if lower.ends_with(".tar.zst") || lower.ends_with(".tzst") {
        let file = File::open(archive_path)?;
        let decoder = ruzstd::decoding::StreamingDecoder::new(file)
            .map_err(|e| DesktopInstallError::Archive(format!("zstd init failed: {e}")))?;
        extract_tar(decoder, dest, strip_top_dir)
    } else {
        Err(DesktopInstallError::UnsupportedArchiveFormat(
            archive_file_name.to_owned(),
        ))
    }
}

fn sanitize_relative_path(raw: &Path) -> Result<PathBuf, DesktopInstallError> {
    let mut clean = PathBuf::new();
    for component in raw.components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DesktopInstallError::PathTraversal(
                    raw.display().to_string(),
                ));
            }
        }
    }
    Ok(clean)
}

fn common_top_dir(paths: &[PathBuf]) -> Option<std::ffi::OsString> {
    let mut top: Option<std::ffi::OsString> = None;
    for path in paths {
        let mut comps = path.components();
        let first = match comps.next() {
            Some(Component::Normal(name)) => name,
            _ => return None,
        };
        // A top-level file (not inside a folder) means there is no single wrapper dir.
        comps.next()?;
        match &top {
            None => top = Some(first.to_os_string()),
            Some(existing) if existing != first => return None,
            Some(_) => {}
        }
    }
    top
}

fn extract_zip(
    archive_path: &Path,
    dest: &Path,
    strip_top_dir: bool,
) -> Result<(), DesktopInstallError> {
    let file = File::open(archive_path)?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|e| DesktopInstallError::Archive(format!("zip open failed: {e}")))?;

    let mut clean_paths = Vec::with_capacity(archive.len());
    for i in 0..archive.len() {
        let entry = archive
            .by_index(i)
            .map_err(|e| DesktopInstallError::Archive(format!("zip entry error: {e}")))?;
        let entry_name = entry
            .name()
            .map_err(|e| DesktopInstallError::Archive(format!("zip entry name error: {e}")))?;
        let clean = sanitize_relative_path(Path::new(entry_name.as_ref()))?;
        if !entry.is_dir() && !clean.as_os_str().is_empty() {
            clean_paths.push(clean);
        }
    }
    let strip_prefix = if strip_top_dir {
        common_top_dir(&clean_paths)
    } else {
        None
    };

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|e| DesktopInstallError::Archive(format!("zip entry error: {e}")))?;
        let entry_name = entry
            .name()
            .map_err(|e| DesktopInstallError::Archive(format!("zip entry name error: {e}")))?;
        let clean = sanitize_relative_path(Path::new(entry_name.as_ref()))?;
        let rel = match &strip_prefix {
            Some(prefix) => match clean.strip_prefix(prefix) {
                Ok(rest) => rest.to_path_buf(),
                Err(_) => clean,
            },
            None => clean,
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        let out_path = dest.join(&rel);
        if entry.is_dir() {
            fs::create_dir_all(&out_path)?;
        } else {
            if let Some(parent) = out_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let mut out_file = File::create(&out_path)?;
            io::copy(&mut entry, &mut out_file)?;
            #[cfg(unix)]
            if let Some(mode) = entry.unix_mode() {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(mode & 0o777));
            }
        }
    }
    Ok(())
}

fn extract_tar<R: Read>(
    reader: R,
    dest: &Path,
    strip_top_dir: bool,
) -> Result<(), DesktopInstallError> {
    let mut archive = tar::Archive::new(reader);
    let mut pending_files: Vec<(PathBuf, Vec<u8>, Option<u32>)> = Vec::new();
    let mut pending_dirs: Vec<PathBuf> = Vec::new();

    for entry_res in archive
        .entries()
        .map_err(|e| DesktopInstallError::Archive(format!("tar read failed: {e}")))?
    {
        let mut entry =
            entry_res.map_err(|e| DesktopInstallError::Archive(format!("tar entry error: {e}")))?;
        let raw_path = entry
            .path()
            .map_err(|e| DesktopInstallError::Archive(format!("tar path error: {e}")))?
            .into_owned();
        let clean = sanitize_relative_path(&raw_path)?;
        if clean.as_os_str().is_empty() {
            continue;
        }
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            pending_dirs.push(clean);
        } else if kind.is_file() {
            let mode = entry.header().mode().ok();
            let mut bytes = Vec::new();
            entry.read_to_end(&mut bytes)?;
            pending_files.push((clean, bytes, mode));
        } else if kind.is_symlink() || kind.is_hard_link() {
            // Skip external/unsafe links inside untrusted archives.
            continue;
        }
    }

    let file_paths: Vec<PathBuf> = pending_files.iter().map(|(p, _, _)| p.clone()).collect();
    let strip_prefix = if strip_top_dir {
        common_top_dir(&file_paths)
    } else {
        None
    };

    for dir in pending_dirs {
        let rel = match &strip_prefix {
            Some(prefix) => match dir.strip_prefix(prefix) {
                Ok(rest) => rest.to_path_buf(),
                Err(_) => dir,
            },
            None => dir,
        };
        if !rel.as_os_str().is_empty() {
            fs::create_dir_all(dest.join(rel))?;
        }
    }
    for (file, bytes, mode) in pending_files {
        let rel = match &strip_prefix {
            Some(prefix) => match file.strip_prefix(prefix) {
                Ok(rest) => rest.to_path_buf(),
                Err(_) => file,
            },
            None => file,
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        let out_path = dest.join(rel);
        if let Some(parent) = out_path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&out_path, &bytes)?;
        #[cfg(unix)]
        if let Some(m) = mode {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&out_path, fs::Permissions::from_mode(m & 0o777));
        }
    }
    Ok(())
}

fn finalize_binaries(root: &Path, declared: &[String]) -> Result<Vec<String>, DesktopInstallError> {
    let mut found = Vec::new();
    for bin in declared {
        let rel = Path::new(bin);
        let direct = root.join(rel);
        let located = if direct.is_file() {
            Some(rel.to_path_buf())
        } else {
            find_file_by_name(root, bin)
        };
        if let Some(rel_found) = located {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let full = root.join(&rel_found);
                let perms = fs::metadata(&full)?.permissions();
                let mode = perms.mode() | 0o111;
                fs::set_permissions(&full, fs::Permissions::from_mode(mode))?;
            }
            found.push(rel_found.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(found)
}

fn find_file_by_name(root: &Path, name: &str) -> Option<PathBuf> {
    fn walk(base: &Path, dir: &Path, name: &str, depth: usize) -> Option<PathBuf> {
        if depth > 4 {
            return None;
        }
        let entries = fs::read_dir(dir).ok()?;
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() && path.file_name().and_then(|n| n.to_str()) == Some(name) {
                return path.strip_prefix(base).ok().map(Path::to_path_buf);
            }
            if path.is_dir() {
                if let Some(found) = walk(base, &path, name, depth + 1) {
                    return Some(found);
                }
            }
        }
        None
    }
    walk(root, root, name, 0)
}

fn link_binaries(
    install_dir: &Path,
    binaries: &[String],
    bin_dir: &Path,
) -> Result<(), DesktopInstallError> {
    if binaries.is_empty() {
        return Ok(());
    }
    fs::create_dir_all(bin_dir)?;
    for rel in binaries {
        let target = install_dir.join(rel);
        let Some(file_name) = target.file_name() else {
            continue;
        };
        let link_path = bin_dir.join(file_name);
        if link_path.exists() || link_path.symlink_metadata().is_ok() {
            let _ = fs::remove_file(&link_path);
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link_path)?;
        #[cfg(not(unix))]
        fs::copy(&target, &link_path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let cursor = Cursor::new(Vec::new());
        let mut zip = zip::ZipWriter::new(cursor);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        for (name, data) in entries {
            zip.start_file(*name, opts).unwrap();
            zip.write_all(data).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    fn make_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        let mut builder = tar::Builder::new(enc);
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, *name, *data).unwrap();
        }
        let enc = builder.into_inner().unwrap();
        enc.finish().unwrap()
    }

    #[test]
    fn detects_managed_installs_via_lock_files_and_prefixes() {
        let tmp = tempfile::tempdir().unwrap();
        let scoop_dir = tmp.path().join("pi-scoop");
        fs::create_dir_all(&scoop_dir).unwrap();
        fs::write(scoop_dir.join(".scoop.managed.lock"), b"").unwrap();
        assert_eq!(
            detect_managed_install(&scoop_dir),
            Some(ManagedInstallOwner::Scoop)
        );
        assert_eq!(
            detect_managed_install(&scoop_dir.join("pi.exe")),
            Some(ManagedInstallOwner::Scoop)
        );

        let nix_dir = tmp.path().join("pi-nix");
        fs::create_dir_all(&nix_dir).unwrap();
        fs::write(nix_dir.join(".nix.managed.lock"), b"").unwrap();
        assert_eq!(
            detect_managed_install(&nix_dir),
            Some(ManagedInstallOwner::Nix)
        );

        assert_eq!(
            detect_managed_install(Path::new("/opt/homebrew/bin/dsh")),
            Some(ManagedInstallOwner::Homebrew)
        );
        assert_eq!(
            detect_managed_install(Path::new("/nix/store/abc-pi/bin/pi")),
            Some(ManagedInstallOwner::Nix)
        );
        assert_eq!(
            detect_managed_install(Path::new("/usr/bin/neomacs")),
            Some(ManagedInstallOwner::SystemPackageManager)
        );
        assert_eq!(detect_managed_install(tmp.path()), None);
    }

    #[test]
    fn installs_and_atomically_upgrades_portable_zip_and_tar_gz() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let bin_dir = tmp.path().join("bin");
        let pkg_id = PackageId::new(getter_core::PackageKind::Generic, "github/xz-dev/pi").unwrap();

        let zip_path = tmp.path().join("pi-linux-x64.zip");
        fs::write(&zip_path, make_zip(&[("pi", b"#!/bin/sh\necho v1\n")])).unwrap();

        let installer = PortableArchiveInstaller {
            artifact: None,
            binaries: vec!["pi".to_owned()],
            strip_top_dir: false,
            install_dir: None,
            recommended_managers: vec!["scoop".to_owned(), "nix".to_owned()],
        };

        let receipt1 = install_portable_archive(
            &data_dir,
            &pkg_id,
            "1.12.0-xz.1",
            &installer,
            &zip_path,
            "pi-linux-x64.zip",
            Some(&bin_dir),
        )
        .unwrap();
        assert_eq!(receipt1.version, "1.12.0-xz.1");
        assert_eq!(receipt1.binaries, vec!["pi"]);

        let dest = PathBuf::from(&receipt1.install_dir);
        assert_eq!(fs::read(dest.join("pi")).unwrap(), b"#!/bin/sh\necho v1\n");
        assert_eq!(
            read_portable_install_receipt(&dest).unwrap().version,
            "1.12.0-xz.1"
        );
        assert!(bin_dir.join("pi").exists());

        // Upgrade with a tar.gz that has a top-level wrapper directory
        let tgz_path = tmp.path().join("pi-linux-x64.tar.gz");
        fs::write(
            &tgz_path,
            make_tar_gz(&[("pi-v2/pi", b"#!/bin/sh\necho v2\n")]),
        )
        .unwrap();
        let installer2 = PortableArchiveInstaller {
            strip_top_dir: true,
            ..installer
        };
        let receipt2 = install_portable_archive(
            &data_dir,
            &pkg_id,
            "1.12.0-xz.2",
            &installer2,
            &tgz_path,
            "pi-linux-x64.tar.gz",
            Some(&bin_dir),
        )
        .unwrap();
        assert_eq!(receipt2.version, "1.12.0-xz.2");
        assert_eq!(fs::read(dest.join("pi")).unwrap(), b"#!/bin/sh\necho v2\n");
    }

    #[test]
    fn refuses_to_overwrite_managed_installation() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let managed_dir = tmp.path().join("managed");
        fs::create_dir_all(&managed_dir).unwrap();
        fs::write(managed_dir.join(".scoop.managed.lock"), b"").unwrap();

        let zip_path = tmp.path().join("pi.zip");
        fs::write(&zip_path, make_zip(&[("pi.exe", b"MZ")])).unwrap();

        let installer = PortableArchiveInstaller {
            artifact: None,
            binaries: vec!["pi.exe".to_owned()],
            strip_top_dir: false,
            install_dir: Some(managed_dir.display().to_string()),
            recommended_managers: vec!["scoop".to_owned()],
        };
        let pkg_id = PackageId::new(getter_core::PackageKind::Generic, "github/xz-dev/pi").unwrap();
        let err = install_portable_archive(
            &data_dir, &pkg_id, "1.12.0", &installer, &zip_path, "pi.zip", None,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            DesktopInstallError::ManagedByPackageManager {
                manager: ManagedInstallOwner::Scoop,
                ..
            }
        ));
    }

    #[test]
    fn rejects_zip_slip_path_traversal() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("data");
        let zip_path = tmp.path().join("evil.zip");
        fs::write(&zip_path, make_zip(&[("../escape.txt", b"pwned")])).unwrap();
        let installer = PortableArchiveInstaller {
            artifact: None,
            binaries: Vec::new(),
            strip_top_dir: false,
            install_dir: None,
            recommended_managers: Vec::new(),
        };
        let pkg_id = PackageId::new(getter_core::PackageKind::Generic, "example/evil").unwrap();
        let err = install_portable_archive(
            &data_dir, &pkg_id, "1.0.0", &installer, &zip_path, "evil.zip", None,
        )
        .unwrap_err();
        assert!(matches!(err, DesktopInstallError::PathTraversal(_)));
    }
}
