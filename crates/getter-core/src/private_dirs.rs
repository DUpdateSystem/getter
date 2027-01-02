//! Create profile directories without inheriting group or other write access from the umask.
use std::{fs, io, path::Path};

/// Creates a single directory. On Linux and Android new directories use mode 0700.
pub fn create_dir(path: impl AsRef<Path>) -> io::Result<()> {
    #[allow(unused_mut)]
    let mut builder = fs::DirBuilder::new();
    set_private(&mut builder);
    builder.create(path)
}

/// Creates a directory and any missing parents. Existing directories keep their permissions.
pub fn create_dir_all(path: impl AsRef<Path>) -> io::Result<()> {
    #[allow(unused_mut)]
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    set_private(&mut builder);
    builder.create(path)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_private(builder: &mut fs::DirBuilder) {
    use std::os::unix::fs::DirBuilderExt;
    builder.mode(0o700);
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn set_private(_builder: &mut fs::DirBuilder) {}
