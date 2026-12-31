//! Removes the retired built-in catalog on upgrade. Applications are now
//! provided by user-added sources such as the official Lua package repository.

use getter_core::PackageId;
use getter_storage::text_state::{
    atomic_write, list_vdb_entries, load_vdb_entry, upsert_vdb_entry, Atom, ConfigLock,
    ReposConfDocument, TextStateLayout, AUTOGEN_TARGET_MARKER,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};

const LEGACY_ID: &str = "curated";
const RECORD_FILE: &str = ".getter-curated.json";
const REGISTERED_MARKER: &str = ".curated-registered";

#[derive(Default, Deserialize)]
struct Record {
    #[serde(default)]
    files: BTreeMap<String, String>,
}

fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn remove_file(path: &Path) -> Result<(), String> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.to_string()),
    }
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false)
}

fn safe_target(root: &Path, relative: &str) -> Option<PathBuf> {
    let parts: Vec<_> = Path::new(relative).components().collect();
    if parts.is_empty() {
        return None;
    }
    let mut path = root.to_path_buf();
    for (i, part) in parts.iter().enumerate() {
        let Component::Normal(name) = part else {
            return None;
        };
        path.push(name);
        if i + 1 < parts.len() {
            match fs::symlink_metadata(&path) {
                Ok(m) if m.file_type().is_dir() => {}
                Ok(_) => return None,
                Err(_) => return None,
            }
        }
    }
    Some(path)
}

fn migrate_tracking_file(path: &Path, packages: &[String]) -> Result<(), String> {
    let content = match fs::read_to_string(path) {
        Ok(c) => c,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.to_string()),
    };
    if !content.contains("::curated") {
        return Ok(());
    }
    let mut output = String::with_capacity(content.len());
    let mut changed = false;
    for (index, line) in content.split_inclusive('\n').enumerate() {
        let trimmed = line.trim();
        let mut replacement = None;
        if !trimmed.starts_with('#') {
            let token = trimmed.split_whitespace().next().unwrap_or("");
            if let Some(unbound) = token.strip_suffix("::curated") {
                let parsed = Atom::parse_at(path, index + 1, token);
                if parsed
                    .map(|atom| packages.contains(&atom.package_id.to_string()))
                    .unwrap_or(false)
                {
                    replacement = Some(line.replacen(token, unbound, 1));
                }
            }
        }
        if let Some(value) = replacement {
            output.push_str(&value);
            changed = true;
        } else {
            output.push_str(line);
        }
    }
    if changed {
        atomic_write(path, &output).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn collect_files(path: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    if path.is_dir() {
        for entry in fs::read_dir(path).map_err(|e| e.to_string())? {
            let p = entry.map_err(|e| e.to_string())?.path();
            if p.is_file() {
                out.push(p);
            }
        }
    } else if path.is_file() {
        out.push(path.to_path_buf());
    }
    Ok(())
}

fn remove_legacy_section(content: &str) -> String {
    let lines: Vec<&str> = content.split_inclusive('\n').collect();
    let mut output = String::new();
    let mut removing = false;
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed == AUTOGEN_TARGET_MARKER {
            if let Some(next) = lines.get(i + 1) {
                if section_name(next.trim()) == Some(LEGACY_ID) {
                    continue;
                }
            }
        }
        if let Some(name) = section_name(trimmed) {
            removing = name == LEGACY_ID;
        }
        if !removing || trimmed.starts_with('#') || trimmed.is_empty() {
            output.push_str(line);
        }
    }
    output
}

fn section_name(trimmed: &str) -> Option<&str> {
    trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .map(str::trim)
}

pub(crate) fn remove_legacy_catalog(data_dir: &Path) -> Result<(), String> {
    let repo_root = data_dir.join("repo");
    let root = repo_root.join(LEGACY_ID);
    let marker = repo_root.join(REGISTERED_MARKER);
    let record_path = root.join(RECORD_FILE);
    if !exists(&marker) && !exists(&record_path) {
        return Ok(());
    }
    if fs::symlink_metadata(&root)
        .map(|m| !m.file_type().is_dir())
        .unwrap_or(false)
    {
        return Err(format!("{} is not a regular directory", root.display()));
    }

    let layout = TextStateLayout::new(data_dir);
    let lock = ConfigLock::acquire(&layout.config_lock).map_err(|e| e.to_string())?;
    let record: Record = match fs::read_to_string(&record_path) {
        Ok(text) => serde_json::from_str(&text).map_err(|e| e.to_string())?,
        Err(e) if e.kind() == ErrorKind::NotFound => Record::default(),
        Err(e) => return Err(e.to_string()),
    };

    let conf = ReposConfDocument::load(&layout.repos_conf).map_err(|e| e.to_string())?;
    let mut user_owned = false;
    if let Some(section) = conf.section(LEGACY_ID) {
        let location =
            crate::text_state_store::resolve_repo_path(data_dir, LEGACY_ID, section.location());
        user_owned = location != root
            || section.sync_uri().is_some()
            || section.sync_type().is_some()
            || section.packages_subdir().is_some();
    }

    let mut packages: Vec<String> = Vec::new();
    for file in record.files.keys() {
        if let Some(package) = Path::new(file).parent() {
            let package = package
                .components()
                .map(|c| c.as_os_str().to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join("/");
            if !package.is_empty() && !packages.contains(&package) {
                packages.push(package);
            }
        }
    }

    if !user_owned {
        let mut tracking = Vec::new();
        for path in [
            &layout.world,
            &layout.sets_dir,
            &layout.package_mask,
            &layout.package_unmask,
            &layout.package_accept_keywords,
            &layout.package_keywords,
            &layout.package_use,
            &layout.package_env,
            &layout.package_license,
        ] {
            collect_files(path, &mut tracking)?;
        }
        for path in tracking {
            migrate_tracking_file(&path, &packages)?;
        }
        for path in conf.source_files() {
            let content = fs::read_to_string(path).map_err(|e| e.to_string())?;
            let doc = ReposConfDocument::parse(path, &content).map_err(|e| e.to_string())?;
            if doc.contains_repo(LEGACY_ID) {
                atomic_write(path, &remove_legacy_section(&content)).map_err(|e| e.to_string())?;
            }
        }
    }
    drop(lock);

    if !user_owned {
        for mut installed in list_vdb_entries(data_dir).map_err(|e| e.to_string())? {
            if installed.repository_id.as_deref() == Some(LEGACY_ID)
                && packages.contains(&installed.package_id)
            {
                if let Some(latest) =
                    load_vdb_entry(data_dir, &installed.package_id).map_err(|e| e.to_string())?
                {
                    installed = latest;
                }
                if installed.repository_id.as_deref() != Some(LEGACY_ID) {
                    continue;
                }
                let repos = crate::text_state_store::list_repositories(data_dir)
                    .map_err(|e| e.to_string())?;
                let id: Option<PackageId> = installed.package_id.parse().ok();
                installed.repository_id = id.and_then(|id| {
                    repos.iter().find_map(|repo| {
                        let path = repo
                            .path
                            .as_ref()
                            .map(PathBuf::from)
                            .unwrap_or_else(|| repo_root.join(repo.id.as_str()));
                        crate::text_state_store::package_exists_in_repo_dir(&path, &id)
                            .then(|| repo.id.as_str().to_owned())
                    })
                });
                upsert_vdb_entry(data_dir, &installed).map_err(|e| e.to_string())?;
            }
        }
    }

    if is_real_dir(&root) {
        for (relative, hash) in &record.files {
            let Some(path) = safe_target(&root, relative) else {
                continue;
            };
            if fs::symlink_metadata(&path)
                .map(|m| m.file_type().is_file())
                .unwrap_or(false)
            {
                let bytes = fs::read(&path).map_err(|e| e.to_string())?;
                let digest = Sha256::digest(&bytes);
                let actual: String = digest.iter().map(|b| format!("{b:02x}")).collect();
                if &actual == hash {
                    remove_file(&path)?;
                }
            }
            let mut parent = path.parent();
            while let Some(dir) = parent {
                if dir == root || !dir.starts_with(&root) {
                    break;
                }
                let _ = fs::remove_dir(dir);
                parent = dir.parent();
            }
        }
        remove_file(&record_path)?;
        let _ = fs::remove_dir(&root);
    }
    remove_file(&marker)?;
    Ok(())
}
