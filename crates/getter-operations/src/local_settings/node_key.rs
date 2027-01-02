//! Signing identity for trusted peer transports. No settings or RPC action exports the key.
use super::{grants::Book, identity_lock, storage, Error};
use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_65_SIGNING};
use der::Decode;
use rustix::{
    fs::{mkdirat, open, openat, renameat_with, unlinkat, AtFlags, Mode, OFlags, RenameFlags},
    io::Errno,
    process::geteuid,
};
use rustls::{
    crypto::aws_lc_rs::sign, pki_types::PrivatePkcs8KeyDer, sign::CertifiedKey, SignatureScheme,
};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
    sync::Arc,
};
use zeroize::Zeroizing;

const KEYS: &str = "private-keys";
#[cfg(target_os = "linux")]
const KEY: &str = "node.pk8";
const SEALED: &str = "node-key.sealed";
const PIN: &str = "node-key.sha256";
const DIRECTORY: OFlags = OFlags::DIRECTORY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

/// A trusted platform adapter, never an RPC-selected key or store. Creation must refuse
/// an existing wrapping key. Opening must never create, delete or replace one.
pub trait KeyProtector: Send + Sync {
    fn seal_new(&self, pkcs8: &[u8]) -> io::Result<Vec<u8>>;
    fn open(&self, sealed: &[u8]) -> io::Result<Vec<u8>>;
}

/// Load the installation's raw-public-key TLS signer, creating it only on first use.
#[cfg(target_os = "linux")]
pub fn local_node_key(data_dir: &Path) -> Result<Arc<CertifiedKey>, Error> {
    load_identity(data_dir, load)
}

/// Called once per authentication, while the embedded host owns the stream.
pub fn protected_node_key(
    data_dir: &Path,
    vault: &dyn KeyProtector,
) -> Result<Arc<CertifiedKey>, Error> {
    load_identity(data_dir, |_, peer, owner| {
        let pin = read(peer, PIN)?;
        let blob = read(peer, SEALED)?;
        let unavailable = || io::Error::other("protected peer key unavailable");
        match (blob, pin) {
            (Some(blob), Some(pin)) => {
                let bytes = Zeroizing::new(vault.open(&blob).map_err(|_| unavailable())?);
                let key = verified(&bytes, &pin, owner)?;
                peer.sync_all()?;
                Ok(key)
            }
            (None, None) if owner.is_none() => {
                let bytes = generate()?;
                let (_, pin) = signer(bytes.as_ref())?;
                let blob = vault.seal_new(bytes.as_ref()).map_err(|_| unavailable())?;
                if !(1..=8192).contains(&blob.len()) {
                    return Err(unavailable());
                }
                publish(peer, SEALED, &blob)?;
                publish(peer, PIN, &pin)?;
                let reopened = Zeroizing::new(vault.open(&blob).map_err(|_| unavailable())?);
                verified(&reopened, &pin, owner)
            }
            _ => Err(unavailable()),
        }
    })
}

fn load_identity(
    data_dir: &Path,
    load_key: impl FnOnce(&File, &File, Option<[u8; 32]>) -> io::Result<Arc<CertifiedKey>>,
) -> Result<Arc<CertifiedKey>, Error> {
    let root = File::from(open(data_dir, DIRECTORY, Mode::empty()).map_err(storage)?);
    check_dir(&root, false).map_err(storage)?;
    let mut peer = root.try_clone().map_err(storage)?;
    for name in ["var", "lib", "getter", "peer"] {
        peer = directory(&peer, name, true).map_err(storage)?;
    }
    let _guard = identity_lock(data_dir)?;
    let owner = Book::owner_key(data_dir)?;
    load_key(&root, &peer, owner).map_err(|e| storage(format!("peer key unavailable: {e}")))
}

fn check_dir(dir: &File, private: bool) -> io::Result<()> {
    let meta = dir.metadata()?;
    if meta.uid() != geteuid().as_raw()
        || meta.mode() & 0o022 != 0
        || (private && meta.mode() & 0o7777 != 0o700)
    {
        return Err(io::Error::other("unsafe directory owner or permissions"));
    }
    Ok(())
}

fn directory(parent: &File, name: &str, create: bool) -> io::Result<File> {
    let open_dir = || openat(parent, name, DIRECTORY, Mode::empty());
    let dir = match open_dir() {
        Err(Errno::NOENT) if create => {
            match mkdirat(parent, name, Mode::RWXU) {
                Ok(()) | Err(Errno::EXIST) => (),
                Err(e) => return Err(e.into()),
            }
            open_dir()
        }
        result => result,
    }?;
    let dir = File::from(dir);
    check_dir(&dir, name == KEYS)?;
    // The process that created this entry may have stopped before syncing its parent.
    parent.sync_all()?;
    Ok(dir)
}

fn read(dir: &File, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | OFlags::NOCTTY;
    let mut file = match openat(dir, name, flags, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != geteuid().as_raw()
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
        || !(1..=8192).contains(&meta.len())
    {
        return Err(io::Error::other("unsafe peer key file or fingerprint"));
    }
    let mut bytes = Zeroizing::new(vec![0; meta.len() as usize]);
    file.read_exact(&mut bytes)?;
    if file.metadata()?.len() != meta.len() {
        return Err(io::Error::other("peer key file changed while reading"));
    }
    Ok(Some(bytes))
}

fn publish(dir: &File, name: &str, bytes: &[u8]) -> io::Result<()> {
    let tmp = format!(".{name}.tmp");
    let flags = OFlags::CREATE | OFlags::EXCL | OFlags::WRONLY | OFlags::CLOEXEC;
    let mut file = File::from(openat(dir, &tmp, flags, Mode::RUSR | Mode::WUSR)?);
    let result = (|| -> io::Result<()> {
        if file.metadata()?.mode() & 0o7777 != 0o600 {
            return Err(io::Error::other("cannot create a mode 0600 peer key file"));
        }
        file.write_all(bytes)?;
        file.sync_all()?;
        renameat_with(dir, &tmp, dir, name, RenameFlags::NOREPLACE)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = unlinkat(dir, &tmp, AtFlags::empty());
    }
    result?;
    dir.sync_all()
}

fn signer(bytes: &[u8]) -> io::Result<(Arc<CertifiedKey>, [u8; 32])> {
    let invalid = || io::Error::other("invalid ML-DSA-65 peer key");
    der::AnyRef::from_der(bytes).map_err(|_| invalid())?;
    let key =
        sign::any_supported_type(&PrivatePkcs8KeyDer::from(bytes).into()).map_err(|_| invalid())?;
    key.choose_scheme(&[SignatureScheme::ML_DSA_65])
        .ok_or_else(invalid)?;
    let spki = key.public_key().ok_or_else(invalid)?.to_vec();
    let pin = Sha256::digest(&spki).into();
    Ok((Arc::new(CertifiedKey::new(vec![spki.into()], key)), pin))
}

fn generate() -> io::Result<aws_lc_rs::pkcs8::Document> {
    PqdsaKeyPair::generate(&ML_DSA_65_SIGNING)
        .and_then(|key| key.to_pkcs8v1())
        .map_err(|_| io::Error::other("cannot generate ML-DSA-65 peer key"))
}

fn verified(bytes: &[u8], pin: &[u8], owner: Option<[u8; 32]>) -> io::Result<Arc<CertifiedKey>> {
    let (key, actual) = signer(bytes)?;
    if pin != actual || owner.is_some_and(|saved| saved != actual) {
        return Err(io::Error::other("peer key fingerprint mismatch"));
    }
    Ok(key)
}

#[cfg(target_os = "linux")]
fn load(root: &File, peer: &File, owner: Option<[u8; 32]>) -> io::Result<Arc<CertifiedKey>> {
    // A deleted key directory or a bit flip in a valid PKCS#8 seed must not change identity.
    let pin = read(peer, PIN)?;
    let first = pin.is_none() && owner.is_none();
    let etc = directory(root, "etc", first)?;
    let keys = directory(&etc, KEYS, first)?;
    match (read(&keys, KEY)?, pin) {
        (Some(bytes), Some(pin)) => {
            let key = verified(&bytes, &pin, owner)?;
            // A previous publish may have renamed the file but failed to sync the directory.
            keys.sync_all()?;
            peer.sync_all()?;
            Ok(key)
        }
        (None, None) if first => {
            let bytes = generate()?;
            let (key, pin) = signer(bytes.as_ref())?;
            publish(&keys, KEY, bytes.as_ref())?;
            publish(peer, PIN, &pin)?;
            Ok(key)
        }
        _ => Err(io::Error::other("missing peer key or fingerprint")),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn visible_files_still_require_directory_sync_before_signing() -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let temp = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()?;
    let root = File::open(temp.path())?;
    let mut peer = root.try_clone()?;
    for name in ["var", "lib", "getter", "peer"] {
        peer = directory(&peer, name, true)?;
    }
    // Linux permits relative open/rename through O_PATH, but fsync fails with EBADF.
    let path_only =
        |dir: &File| openat(dir, ".", DIRECTORY | OFlags::PATH, Mode::empty()).map(File::from);
    let unsynced = path_only(&peer)?;
    let failed_sync = |result: io::Result<Arc<CertifiedKey>>| {
        assert_eq!(
            result.err().and_then(|e| e.raw_os_error()),
            Some(Errno::BADF.raw_os_error())
        );
    };
    failed_sync(load(&root, &unsynced, None));
    let pin = read(&peer, PIN)?.expect("fingerprint rename must have succeeded");
    let key = temp.path().join("etc/private-keys/node.pk8");
    let inode = key.metadata()?.ino();
    failed_sync(load(&root, &unsynced, None));
    failed_sync(load(&path_only(&root)?, &peer, None));
    let signer = local_node_key(temp.path()).unwrap();
    assert_eq!(
        Sha256::digest(signer.end_entity_cert().unwrap()).as_slice(),
        pin.as_slice()
    );
    assert_eq!(key.metadata()?.ino(), inode);
    Ok(())
}
