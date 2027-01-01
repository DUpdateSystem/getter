// Locate the core executable relative to the shared library containing this code.
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

#[cfg(any(
    windows,
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd"
))]
#[inline(never)]
extern "C" fn module_anchor() {
    std::hint::black_box(());
}

#[cfg(any(
    windows,
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd"
))]
fn anchor_address() -> *const std::ffi::c_void {
    let anchor: extern "C" fn() = module_anchor;
    anchor as *const std::ffi::c_void
}

pub(super) fn loaded_module_dir() -> Option<&'static Path> {
    static DIR: OnceLock<Option<PathBuf>> = OnceLock::new();
    DIR.get_or_init(|| {
        let path = loaded_module_path()?;
        if path.as_os_str().is_empty() {
            return None;
        }
        std::path::absolute(path)
            .ok()?
            .parent()
            .map(Path::to_path_buf)
    })
    .as_deref()
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "freebsd"))]
fn loaded_module_path() -> Option<PathBuf> {
    use std::ffi::{c_char, c_int, c_void, CStr};
    use std::os::unix::ffi::OsStrExt;

    #[repr(C)]
    struct DlInfo {
        fname: *const c_char,
        fbase: *mut c_void,
        sname: *const c_char,
        saddr: *mut c_void,
    }

    #[cfg_attr(all(target_os = "linux", target_env = "gnu"), link(name = "dl"))]
    extern "C" {
        fn dladdr(addr: *const c_void, info: *mut DlInfo) -> c_int;
    }

    let mut info = std::mem::MaybeUninit::<DlInfo>::zeroed();
    // SAFETY: the address belongs to this module and info is a valid output
    // structure. The returned filename remains valid while the module is loaded.
    unsafe {
        if dladdr(anchor_address(), info.as_mut_ptr()) == 0 {
            return None;
        }
        let info = info.assume_init();
        if info.fname.is_null() {
            return None;
        }
        Some(PathBuf::from(std::ffi::OsStr::from_bytes(
            CStr::from_ptr(info.fname).to_bytes(),
        )))
    }
}

#[cfg(windows)]
fn loaded_module_path() -> Option<PathBuf> {
    use std::ffi::{c_void, OsString};
    use std::os::windows::ffi::OsStringExt;

    const FROM_ADDRESS: u32 = 0x0000_0004;
    const UNCHANGED_REFCOUNT: u32 = 0x0000_0002;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetModuleHandleExW(flags: u32, name: *const u16, module: *mut *mut c_void) -> i32;
        fn GetModuleFileNameW(module: *mut c_void, filename: *mut u16, size: u32) -> u32;
    }

    // SAFETY: FROM_ADDRESS makes the second argument an address in this module.
    // The buffer is writable for the length passed to GetModuleFileNameW.
    unsafe {
        let mut module = std::ptr::null_mut();
        if GetModuleHandleExW(
            FROM_ADDRESS | UNCHANGED_REFCOUNT,
            anchor_address().cast::<u16>(),
            &mut module,
        ) == 0
        {
            return None;
        }
        let mut buffer = vec![0u16; 512];
        loop {
            let len = GetModuleFileNameW(module, buffer.as_mut_ptr(), buffer.len() as u32) as usize;
            if len == 0 {
                return None;
            }
            if len < buffer.len() {
                return Some(PathBuf::from(OsString::from_wide(&buffer[..len])));
            }
            if buffer.len() >= 32768 {
                return None;
            }
            buffer.resize(buffer.len() * 2, 0);
        }
    }
}

#[cfg(not(any(
    windows,
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd"
)))]
fn loaded_module_path() -> Option<PathBuf> {
    None
}

pub(super) fn find_near(dir: &Path, names: &[&str]) -> Option<PathBuf> {
    let mut dirs = vec![dir.to_path_buf()];
    if let Some(parent) = dir.parent() {
        dirs.push(parent.to_path_buf());
        dirs.push(parent.join("bin"));
    }
    for dir in dirs {
        for name in names {
            let candidate = dir.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_core_in_library_relative_layouts() {
        let temp = tempfile::tempdir().unwrap();
        let lib = temp.path().join("App Image").join("lib");
        std::fs::create_dir_all(&lib).unwrap();
        let root = lib.parent().unwrap().to_path_buf();
        let names = &["upa", "getter-cli", "getter"];
        assert_eq!(find_near(&lib, names), None);

        // Directories with a candidate name must not be treated as executables.
        std::fs::create_dir(lib.join("upa")).unwrap();
        std::fs::create_dir(root.join("bin")).unwrap();
        for candidate in [
            root.join("bin").join("getter-cli"),
            root.join("getter-cli"),
            lib.join("getter-cli"),
        ] {
            std::fs::write(&candidate, b"").unwrap();
            assert_eq!(find_near(&lib, names), Some(candidate));
        }
    }

    #[cfg(any(
        windows,
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd"
    ))]
    #[test]
    fn locates_directory_of_loaded_module() {
        let exe = std::env::current_exe().unwrap();
        let dir = loaded_module_dir().unwrap();
        assert_eq!(
            std::fs::canonicalize(dir).unwrap(),
            std::fs::canonicalize(exe.parent().unwrap()).unwrap()
        );
    }
}
