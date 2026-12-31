//! Built-in curated cross-platform software catalog.
//!
//! Getter ships a small repository of generic package definitions for
//! cross-platform standard software (Strata, Pi, and the Node.js runtime that
//! Pi depends on). On bootstrap the files are materialized under
//! <data-dir>/repo/curated and registered as repository curated, so
//! repo.packages (Discover) lists them without any extra setup.
//!
//! Files are only rewritten when they still match what getter last wrote
//! (tracked in .getter-curated.json), so local edits are preserved. Once the
//! repository has been registered, a marker file records it; if the user later
//! removes the curated repository, getter does not add it back.

use crate::text_state_store;
use getter_core::RepositoryId;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const CURATED_REPOSITORY_ID: &str = "curated";
const RECORD_FILE: &str = ".getter-curated.json";
const REGISTERED_MARKER: &str = ".curated-registered";

struct CuratedFile {
    path: &'static str,
    contents: &'static str,
}

const CURATED_FILES: &[CuratedFile] = &[
    CuratedFile {
        path: "generic/github/Niko1221/Strata/metadata.jsonc",
        contents: include_str!("../curated/generic/github/Niko1221/Strata/metadata.jsonc"),
    },
    CuratedFile {
        path: "generic/github/Niko1221/Strata/9999.lua",
        contents: include_str!("../curated/generic/github/Niko1221/Strata/9999.lua"),
    },
    CuratedFile {
        path: "generic/github/earendil-works/pi/metadata.jsonc",
        contents: include_str!("../curated/generic/github/earendil-works/pi/metadata.jsonc"),
    },
    CuratedFile {
        path: "generic/github/earendil-works/pi/9999.lua",
        contents: include_str!("../curated/generic/github/earendil-works/pi/9999.lua"),
    },
    CuratedFile {
        path: "generic/nodejs/metadata.jsonc",
        contents: include_str!("../curated/generic/nodejs/metadata.jsonc"),
    },
    CuratedFile {
        path: "generic/nodejs/9999.lua",
        contents: include_str!("../curated/generic/nodejs/9999.lua"),
    },
];

#[derive(Debug, Default, Serialize, Deserialize)]
struct CuratedRecord {
    #[serde(default)]
    files: BTreeMap<String, String>,
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Materializes the built-in curated repository and registers it once.
pub fn ensure_curated_repository(data_dir: &Path) -> Result<(), String> {
    let repo_root = data_dir.join("repo");
    let curated_root = repo_root.join(CURATED_REPOSITORY_ID);
    fs::create_dir_all(&curated_root).map_err(|e| e.to_string())?;

    let record_path = curated_root.join(RECORD_FILE);
    let mut record: CuratedRecord = fs::read_to_string(&record_path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default();
    let mut changed = false;

    for file in CURATED_FILES {
        let target = curated_root.join(file.path);
        let shipped = sha256_hex(file.contents.as_bytes());
        let existing = fs::read(&target).ok();
        let write = match &existing {
            None => true,
            Some(bytes) => {
                let current = sha256_hex(bytes);
                if current == shipped {
                    false
                } else {
                    // Only replace files that are exactly what getter wrote before.
                    record.files.get(file.path) == Some(&current)
                }
            }
        };
        if write {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
            fs::write(&target, file.contents).map_err(|e| e.to_string())?;
        }
        if record.files.get(file.path) != Some(&shipped) {
            record.files.insert(file.path.to_owned(), shipped);
            changed = true;
        }
    }
    if changed || !record_path.exists() {
        let text = serde_json::to_string_pretty(&record).map_err(|e| e.to_string())?;
        fs::write(&record_path, text + "\n").map_err(|e| e.to_string())?;
    }

    let marker = repo_root.join(REGISTERED_MARKER);
    if marker.exists() {
        return Ok(());
    }
    let id = RepositoryId::new(CURATED_REPOSITORY_ID).map_err(|e| e.to_string())?;
    let registered = text_state_store::list_repositories(data_dir)
        .map_err(|e| e.to_string())?
        .iter()
        .any(|repo| repo.id == id);
    if !registered {
        text_state_store::upsert_repository(data_dir, &id, Some(&curated_root), None, None, false)
            .map_err(|e| e.to_string())?;
    }
    fs::write(&marker, "registered\n").map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curated_repository_is_materialized_registered_and_listed() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        crate::startup::bootstrap_data_dir(data_dir).unwrap();
        let root = data_dir.join("repo").join(CURATED_REPOSITORY_ID);
        for file in CURATED_FILES {
            assert!(root.join(file.path).is_file(), "{}", file.path);
        }
        let repos = text_state_store::list_repositories(data_dir).unwrap();
        assert!(repos.iter().any(|r| r.id.as_str() == CURATED_REPOSITORY_ID));

        let layout =
            getter_core::repository::RepositoryPackageDirectoryLayout::load(&root).unwrap();
        assert_eq!(layout.packages.len(), 3);
    }

    #[test]
    fn curated_repository_preserves_local_edits() {
        let temp = tempfile::tempdir().unwrap();
        let data_dir = temp.path();
        crate::startup::bootstrap_data_dir(data_dir).unwrap();
        let edited = data_dir
            .join("repo")
            .join(CURATED_REPOSITORY_ID)
            .join("generic/nodejs/9999.lua");
        fs::write(&edited, "-- local edit\n").unwrap();
        ensure_curated_repository(data_dir).unwrap();
        assert_eq!(fs::read_to_string(&edited).unwrap(), "-- local edit\n");
    }
}
