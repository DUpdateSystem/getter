use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, BufReader, Read};
use std::path::{Component, Path, PathBuf};

const MAX_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_ENTRIES: usize = 100_000;

/// The caller owns a fresh, private directory and discards it on error.
pub(super) fn unpack(archive: &Path, destination: &Path) -> Result<(), String> {
    let mut output = Output {
        root: destination,
        directories: HashMap::new(),
        files: 0,
        remaining: MAX_BYTES,
    };
    let name = archive
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_ascii_lowercase();
    File::open(archive)
        .and_then(|file| {
            let input = BufReader::new(file);
            if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
                output.tar(flate2::read::MultiGzDecoder::new(input))
            } else if name.ends_with(".tar") {
                output.tar(input)
            } else if name.ends_with(".zip") {
                output.zip(input)
            } else {
                Err(io::Error::other("unsupported archive format"))
            }
        })
        .map_err(|err| format!("cannot unpack {}: {err}", archive.display()))
}

struct Output<'a> {
    root: &'a Path,
    // A directory may be declared once, even after its children.
    directories: HashMap<PathBuf, bool>,
    files: usize,
    remaining: u64,
}

impl Output<'_> {
    fn tar(&mut self, input: impl Read) -> io::Result<()> {
        // Bound headers and padding too, and drain to verify the gzip trailer.
        let mut archive = tar::Archive::new(input.take(MAX_BYTES + 1));
        for (index, entry) in archive.entries()?.enumerate() {
            if index >= MAX_ENTRIES {
                return Err(io::Error::other("too many tar entries"));
            }
            let entry = entry?;
            let kind = entry.header().entry_type();
            if kind.is_pax_global_extensions() {
                continue;
            }
            if !kind.is_file() && !kind.is_dir() {
                return Err(io::Error::other("unsupported tar entry type"));
            }
            let path = entry.path()?.into_owned();
            self.write(
                &path,
                kind.is_dir(),
                entry.header().mode()?,
                entry.size(),
                entry,
            )?;
        }
        let mut input = archive.into_inner();
        io::copy(&mut input, &mut io::sink())?;
        if input.limit() == 0 {
            return Err(io::Error::other("expanded tar exceeds size limit"));
        }
        Ok(())
    }

    fn zip(&mut self, input: BufReader<File>) -> io::Result<()> {
        let mut archive = zip::ZipArchive::new(input)?;
        if archive.len() > MAX_ENTRIES {
            return Err(io::Error::other("too many zip entries"));
        }
        archive.validate_header_consistency()?;
        for index in 0..archive.len() {
            let entry = archive.by_index(index)?;
            let mode = entry.unix_mode().unwrap_or_default();
            let kind = mode & 0o170000;
            let expected = if entry.is_dir() { 0o040000 } else { 0o100000 };
            if kind != 0 && kind != expected {
                return Err(io::Error::other("unsupported zip entry type"));
            }
            let name = entry.name()?.into_owned();
            self.write(Path::new(&name), entry.is_dir(), mode, entry.size(), entry)?;
        }
        Ok(())
    }

    fn write(
        &mut self,
        path: &Path,
        dir: bool,
        mode: u32,
        size: u64,
        mut input: impl Read,
    ) -> io::Result<()> {
        if size > self.remaining || (dir && size != 0) {
            return Err(io::Error::other("invalid or excessive archive entry size"));
        }
        let bytes = path.as_os_str().as_encoded_bytes();
        if bytes.is_empty()
            || bytes.len() > 4096
            || bytes.iter().any(|b| matches!(b, b'\\' | b':' | 0))
        {
            return Err(io::Error::other("invalid archive path"));
        }
        let mut target = self.root.to_owned();
        let mut parts = path.components().peekable();
        while let Some(part) = parts.next() {
            match part {
                Component::CurDir => continue,
                Component::Normal(name) => target.push(name),
                _ => return Err(io::Error::other("unsafe archive path")),
            }
            if !dir && parts.peek().is_none() {
                self.files += 1;
                break;
            }
            if !self.directories.contains_key(&target) {
                if self.files + self.directories.len() >= MAX_ENTRIES {
                    return Err(io::Error::other("too many extracted paths"));
                }
                fs::create_dir(&target)?;
                self.directories.insert(target.clone(), false);
            }
        }
        if dir {
            let declared = self.directories.entry(target).or_default();
            if *declared {
                return Err(io::Error::other("duplicate directory"));
            }
            *declared = true;
            return Ok(());
        }
        if self.files + self.directories.len() > MAX_ENTRIES {
            return Err(io::Error::other("too many extracted paths"));
        }
        let mut file = File::create_new(target)?;
        if io::copy(&mut input.by_ref().take(size), &mut file)? != size
            || input.read(&mut [0])? != 0
        {
            return Err(io::Error::other("archive entry size mismatch"));
        }
        self.remaining -= size;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut permissions = file.metadata()?.permissions();
            permissions.set_mode(permissions.mode() | (mode & 0o111));
            file.set_permissions(permissions)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tar::EntryType::*;
    use zip::write::SimpleFileOptions;

    fn tar_bytes(entries: &[(&str, tar::EntryType)]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        for &(name, kind) in entries {
            let mut header = tar::Header::new_gnu();
            header.as_mut_bytes()[..name.len()].copy_from_slice(name.as_bytes());
            header.set_entry_type(kind);
            header.set_mode(0o7750);
            let data = if kind.is_file() { "run" } else { "" };
            header.set_size(data.len() as u64);
            header.set_cksum();
            builder.append(&header, data.as_bytes()).unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn extract(name: &str, data: &[u8], ok: bool) {
        let tmp = tempfile::tempdir().unwrap();
        let archive = tmp.path().join(name);
        let out = tmp.path().join("out");
        fs::create_dir(&out).unwrap();
        fs::write(&archive, data).unwrap();
        let result = unpack(&archive, &out);
        assert!(!tmp.path().join("escape").exists());
        if ok {
            result.unwrap();
            let script = out.join("root/run");
            assert_eq!(fs::read(&script).unwrap(), b"run");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                assert_eq!(
                    script.metadata().unwrap().permissions().mode() & 0o7111,
                    0o110
                );
            }
        } else {
            result.unwrap_err();
        }
    }

    #[test]
    fn tar_formats_keep_executable_and_validate_gzip_trailer() {
        let tar = tar_bytes(&[("./root/run", Regular), ("root/", Directory)]);
        extract("source.tar", &tar, true);
        let mut gzip = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        gzip.write_all(&tar).unwrap();
        let compressed = gzip.finish().unwrap();
        extract("source.tar.gz", &compressed, true);
        extract("source.tgz", &compressed, true);
        extract("bad.tgz", &compressed[..compressed.len() - 1], false);
    }

    #[test]
    fn tar_rejects_unsafe_paths_special_entries_and_collisions() {
        for name in [
            "../escape",
            "x/../../escape",
            "C:/escape",
            "..\\escape",
            "/absolute",
        ] {
            extract("bad.tar", &tar_bytes(&[(name, Regular)]), false);
        }
        for kind in [Symlink, Link, Char, Block, Fifo] {
            extract("bad.tar", &tar_bytes(&[("x", kind)]), false);
        }
        for entry in [("./x", Regular), ("x/y", Regular), ("x", Directory)] {
            extract("bad.tar", &tar_bytes(&[("x", Regular), entry]), false);
        }
        extract(
            "bad.tar",
            &tar_bytes(&[("x", Directory), ("./x", Directory)]),
            false,
        );
    }

    #[test]
    fn zip_keeps_executable_and_rejects_escape_link_and_collision() {
        for name in ["root/run", "../escape", "link", "duplicate"] {
            let mut zip = zip::ZipWriter::new(io::Cursor::new(Vec::new()));
            let options = SimpleFileOptions::default().unix_permissions(0o750);
            match name {
                "link" => zip.add_symlink("link", "../escape", options).unwrap(),
                "duplicate" => {
                    zip.start_file("x", options).unwrap();
                    zip.start_file("./x", options).unwrap();
                }
                _ => {
                    zip.start_file(name, options).unwrap();
                    zip.write_all(b"run").unwrap();
                }
            }
            extract(
                "source.zip",
                &zip.finish().unwrap().into_inner(),
                name == "root/run",
            );
        }
    }

    #[test]
    fn bounds_total_bytes_actual_bytes_and_implicit_directories() {
        let tmp = tempfile::tempdir().unwrap();
        let mut output = Output {
            root: tmp.path(),
            directories: HashMap::new(),
            files: MAX_ENTRIES - 3,
            remaining: 3,
        };
        output
            .write(Path::new("a"), false, 0, 2, &b"ab"[..])
            .unwrap();
        assert!(output
            .write(Path::new("b"), false, 0, 2, &b"cd"[..])
            .is_err());
        assert!(output
            .write(Path::new("c"), false, 0, 1, &b"ef"[..])
            .is_err());
        assert!(output
            .write(Path::new("d/e"), false, 0, 0, io::empty())
            .is_err());
    }
}
