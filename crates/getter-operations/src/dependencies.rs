//! Portage-style versioned package dependency graph, constraint evaluation,
//! topological ordering, conflict detection, and unused-dependency (`depclean`
//! / `autoremove`) planning and execution.

use crate::text_state_store;
#[cfg(feature = "lua")]
use getter_core::lua::evaluate_package_directory_script;
use getter_core::repository::{
    PackageDirectory, PackageDirectoryMetadata, RepositoryPackageDirectoryLayout,
};
use getter_core::{PackageId, RepositoryId};
use getter_storage::text_state::{
    list_vdb_entries, remove_vdb_entry, resolve_world_selection, Atom, SetDocument, TextStateError,
    VdbRecord, VersionOp, WorldDocument, WorldSetsDocument,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum DependencyOperationError {
    #[error("invalid package id '{0}'")]
    InvalidPackageId(String),
    #[error("text-state operation failed: {0}")]
    TextState(#[from] TextStateError),
    #[error("invalid parameters: {0}")]
    InvalidParams(String),
}

impl DependencyOperationError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidPackageId(_) => "dependencies.invalid_package_id",
            Self::TextState(_) => "storage.error",
            Self::InvalidParams(_) => "dependencies.invalid_params",
        }
    }

    pub fn rpc_code(&self) -> i64 {
        match self {
            Self::InvalidPackageId(_) | Self::InvalidParams(_) => -32602,
            Self::TextState(_) => -32603,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyStatus {
    Satisfied,
    Missing,
    VersionMismatch,
    Conflict,
    InvalidAtom,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyEdge {
    pub atom: String,
    pub package_id: Option<String>,
    pub constraint: Option<String>,
    pub repository: Option<String>,
    pub installed_version: Option<String>,
    pub satisfied: bool,
    pub status: DependencyStatus,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReverseDependencyEdge {
    pub package_id: String,
    pub atom: String,
    pub constraint: Option<String>,
    pub installed_version: Option<String>,
    pub satisfied: bool,
    pub status: DependencyStatus,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyConflict {
    pub target_package_id: String,
    pub candidate_version: Option<String>,
    pub required_by: String,
    pub atom: String,
    pub constraint: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageDependenciesResult {
    pub package_id: String,
    pub installed_version: Option<String>,
    pub is_world: bool,
    pub dependencies: Vec<DependencyEdge>,
    pub required_by: Vec<ReverseDependencyEdge>,
    pub transitive_order: Vec<String>,
    pub cycles: Vec<Vec<String>>,
    pub conflicts: Vec<DependencyConflict>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnusedDependencyEntry {
    pub package_id: String,
    pub installed_version: String,
    pub name: String,
    pub repository_id: Option<String>,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoremovePlanResult {
    pub unused_dependencies: Vec<UnusedDependencyEntry>,
    pub world_packages: Vec<String>,
    pub vdb_packages: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoremoveItemResult {
    pub package_id: String,
    pub removed: bool,
    pub installed_version: Option<String>,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoremoveExecuteResult {
    pub removed: Vec<String>,
    pub skipped: Vec<AutoremoveItemResult>,
    pub results: Vec<AutoremoveItemResult>,
}

#[derive(Debug, Clone)]
struct CatalogPackageInfo {
    repository_id: RepositoryId,
    display_name: String,
    metadata: PackageDirectoryMetadata,
    package_dir: PackageDirectory,
}

struct DependencyContext {
    vdb: BTreeMap<String, VdbRecord>,
    world: BTreeSet<String>,
    catalog: BTreeMap<String, CatalogPackageInfo>,
    known_packages: Vec<PackageId>,
    raw_depends: BTreeMap<String, Vec<String>>,
}

impl DependencyContext {
    fn load(data_dir: &Path) -> Result<Self, DependencyOperationError> {
        let vdb_entries = list_vdb_entries(data_dir)?;
        let mut vdb = BTreeMap::new();
        for record in vdb_entries {
            vdb.insert(record.package_id.clone(), record);
        }

        let world = load_world_package_ids(data_dir)?;
        let catalog = load_catalog(data_dir)?;

        let mut known_set: BTreeSet<String> = BTreeSet::new();
        known_set.extend(catalog.keys().cloned());
        known_set.extend(vdb.keys().cloned());
        known_set.extend(world.iter().cloned());
        let known_packages: Vec<PackageId> = known_set
            .into_iter()
            .filter_map(|id| id.parse::<PackageId>().ok())
            .collect();

        let mut raw_depends = BTreeMap::new();
        for (pkg_id, info) in &catalog {
            let target_ver = vdb.get(pkg_id).map(|r| r.version.as_str());
            let deps = collect_declared_depends(info, target_ver);
            if !deps.is_empty() {
                raw_depends.insert(pkg_id.clone(), deps);
            }
        }

        Ok(Self {
            vdb,
            world,
            catalog,
            known_packages,
            raw_depends,
        })
    }

    fn depends_for(&self, package_id: &str, version_override: Option<&str>) -> Vec<String> {
        if let Some(ver) = version_override {
            if let Some(info) = self.catalog.get(package_id) {
                return collect_declared_depends(info, Some(ver));
            }
        }
        self.raw_depends
            .get(package_id)
            .cloned()
            .unwrap_or_default()
    }

    fn parse_atom(&self, raw: &str) -> Result<Atom, TextStateError> {
        Atom::parse_at_with_known_packages(Path::new("depends"), 1, raw, self.known_packages.iter())
    }

    fn display_name(&self, package_id: &str) -> String {
        self.catalog
            .get(package_id)
            .map(|info| info.display_name.clone())
            .unwrap_or_else(|| package_id.to_owned())
    }

    fn parsed_dep_targets(&self, package_id: &str) -> Vec<(String, Atom)> {
        let mut out = Vec::new();
        for raw in self.depends_for(package_id, None) {
            if let Ok(atom) = self.parse_atom(&raw) {
                out.push((raw, atom));
            }
        }
        out
    }
}

fn load_world_package_ids(data_dir: &Path) -> Result<BTreeSet<String>, DependencyOperationError> {
    let state_layout = text_state_store::layout(data_dir);
    let world_doc = WorldDocument::load(&state_layout.world)?;
    let world_sets_doc = WorldSetsDocument::load(&state_layout.world_sets)?;

    let mut sets = BTreeMap::new();
    if state_layout.sets_dir.is_dir() {
        if let Ok(entries) = std::fs::read_dir(&state_layout.sets_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }
                let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                    continue;
                };
                if name.starts_with('.') {
                    continue;
                }
                if let Ok(doc) = SetDocument::load(&path) {
                    sets.insert(name.to_owned(), doc);
                }
            }
        }
    }

    let resolved = resolve_world_selection(&world_doc, &world_sets_doc, &sets)?;
    let mut ids = BTreeSet::new();
    for atom in resolved.atoms {
        ids.insert(atom.package_id.to_string());
    }
    Ok(ids)
}

fn load_catalog(
    data_dir: &Path,
) -> Result<BTreeMap<String, CatalogPackageInfo>, DependencyOperationError> {
    let mut repos = text_state_store::list_repositories(data_dir)?;
    // Highest priority first, deterministic tie-breaker by repository id.
    repos.sort_by(|a, b| {
        b.priority
            .value()
            .cmp(&a.priority.value())
            .then_with(|| a.id.as_str().cmp(b.id.as_str()))
    });

    let state_layout = text_state_store::layout(data_dir);
    let mut catalog = BTreeMap::new();
    for repo in repos {
        let repo_path = repo
            .path
            .as_deref()
            .map(PathBuf::from)
            .unwrap_or_else(|| state_layout.repo_root.join(repo.id.as_str()));
        if !repo_path.is_dir() {
            continue;
        }
        let Ok(layout) = RepositoryPackageDirectoryLayout::load(&repo_path) else {
            continue;
        };
        for pkg in &layout.packages {
            let key = pkg.id.to_string();
            if catalog.contains_key(&key) {
                continue;
            }
            let Ok(metadata) = layout.package_metadata(pkg) else {
                continue;
            };
            let display_name = metadata.display_name_for(&pkg.id);
            catalog.insert(
                key,
                CatalogPackageInfo {
                    repository_id: repo.id.clone(),
                    display_name,
                    metadata,
                    package_dir: pkg.clone(),
                },
            );
        }
    }
    Ok(catalog)
}

fn collect_declared_depends(
    info: &CatalogPackageInfo,
    target_version: Option<&str>,
) -> Vec<String> {
    let mut merged = info.metadata.depends.clone();

    #[cfg(feature = "lua")]
    if !info.package_dir.version_scripts.is_empty() {
        let selected_script = target_version
            .and_then(|ver| {
                info.package_dir
                    .version_scripts
                    .iter()
                    .find(|s| s.version == ver)
            })
            .or_else(|| info.package_dir.version_scripts.last());

        if let Some(script) = selected_script {
            if let Ok(resolved) = evaluate_package_directory_script(
                &info.repository_id,
                &info.package_dir,
                &info.metadata,
                script,
            ) {
                for dep in resolved.depends {
                    if !merged.contains(&dep) {
                        merged.push(dep);
                    }
                }
                if let Some(ver) = target_version {
                    for candidate in &resolved.updates {
                        if candidate.version == ver {
                            for dep in &candidate.depends {
                                if !merged.contains(dep) {
                                    merged.push(dep.clone());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    merged
}

pub fn format_atom_constraint(atom: &Atom) -> Option<String> {
    let version = atom.version.as_deref()?;
    match atom.op {
        VersionOp::None => None,
        VersionOp::EqualsPrefix => Some(format!("={version}*")),
        op => Some(format!("{}{version}", op.prefix())),
    }
}

fn evaluate_atom_against(
    atom: &Atom,
    raw_atom: &str,
    actual_version: Option<&str>,
    actual_repo: Option<&RepositoryId>,
) -> (bool, DependencyStatus, Option<String>) {
    let Some(ver) = actual_version else {
        return (
            false,
            DependencyStatus::Missing,
            Some("not installed".to_owned()),
        );
    };
    if atom.matches(&atom.package_id, Some(ver), actual_repo) {
        (true, DependencyStatus::Satisfied, None)
    } else {
        let constraint = format_atom_constraint(atom).unwrap_or_else(|| raw_atom.to_owned());
        (
            false,
            DependencyStatus::VersionMismatch,
            Some(format!(
                "installed version {ver} does not satisfy {constraint}"
            )),
        )
    }
}

/// Computes direct dependencies, reverse dependencies (`required_by`),
/// topological install/update order, cycle detection, and version conflicts
/// for `package_id`.
///
/// When `candidate_version` is provided, reverse dependencies from other
/// installed packages are also checked against `candidate_version` to detect
/// upgrade-breaking version conflicts (e.g. a module requiring `<lsposed-2.0.0`
/// when upgrading `lsposed` to `2.0.0`).
pub fn package_dependencies(
    data_dir: &Path,
    package_id: &str,
    candidate_version: Option<&str>,
) -> Result<PackageDependenciesResult, DependencyOperationError> {
    let parsed_id: PackageId = package_id
        .trim()
        .parse()
        .map_err(|_| DependencyOperationError::InvalidPackageId(package_id.to_owned()))?;
    let pkg_key = parsed_id.to_string();

    let ctx = DependencyContext::load(data_dir)?;
    let installed_record = ctx.vdb.get(&pkg_key);
    let installed_version = installed_record.map(|r| r.version.clone());
    let is_world = ctx.world.contains(&pkg_key);

    let effective_version = candidate_version.or(installed_version.as_deref());
    let raw_deps = ctx.depends_for(&pkg_key, effective_version);

    let mut dependencies = Vec::with_capacity(raw_deps.len());
    let mut parsed_atoms_by_target: BTreeMap<String, Vec<(String, Atom)>> = BTreeMap::new();

    for raw in &raw_deps {
        match ctx.parse_atom(raw) {
            Ok(atom) => {
                let target_id = atom.package_id.to_string();
                let target_vdb = ctx.vdb.get(&target_id);
                let target_ver = target_vdb.map(|r| r.version.as_str());
                let target_repo = target_vdb
                    .and_then(|r| r.repository_id.as_deref())
                    .and_then(|s| s.parse::<RepositoryId>().ok());
                let (satisfied, status, reason) =
                    evaluate_atom_against(&atom, raw, target_ver, target_repo.as_ref());
                parsed_atoms_by_target
                    .entry(target_id.clone())
                    .or_default()
                    .push((raw.clone(), atom.clone()));
                dependencies.push(DependencyEdge {
                    atom: raw.clone(),
                    package_id: Some(target_id),
                    constraint: format_atom_constraint(&atom),
                    repository: atom.repository.as_ref().map(|r| r.to_string()),
                    installed_version: target_ver.map(str::to_owned),
                    satisfied,
                    status,
                    reason,
                });
            }
            Err(err) => {
                dependencies.push(DependencyEdge {
                    atom: raw.clone(),
                    package_id: None,
                    constraint: None,
                    repository: None,
                    installed_version: None,
                    satisfied: false,
                    status: DependencyStatus::InvalidAtom,
                    reason: Some(err.to_string()),
                });
            }
        }
    }

    // Reverse dependencies across all installed VDB packages (and @world packages).
    let mut candidate_dependents: BTreeSet<String> = ctx.vdb.keys().cloned().collect();
    candidate_dependents.extend(ctx.world.iter().cloned());
    candidate_dependents.remove(&pkg_key);

    let pkg_repo = installed_record
        .and_then(|r| r.repository_id.as_deref())
        .and_then(|s| s.parse::<RepositoryId>().ok());

    let mut required_by = Vec::new();
    let mut conflicts = Vec::new();

    for dep_pkg in candidate_dependents {
        for (raw, atom) in ctx.parsed_dep_targets(&dep_pkg) {
            if atom.package_id != parsed_id {
                continue;
            }
            let dep_installed_ver = ctx.vdb.get(&dep_pkg).map(|r| r.version.clone());
            let (satisfied, mut status, mut reason) =
                evaluate_atom_against(&atom, &raw, installed_version.as_deref(), pkg_repo.as_ref());

            // If a candidate version is being evaluated, check whether it breaks this dependent.
            if let Some(cand_ver) = candidate_version {
                if !atom.matches(&parsed_id, Some(cand_ver), pkg_repo.as_ref()) {
                    let constraint = format_atom_constraint(&atom).unwrap_or_else(|| raw.clone());
                    let conflict_reason = format!(
                        "candidate version {cand_ver} of {pkg_key} violates {constraint} required by {dep_pkg}"
                    );
                    conflicts.push(DependencyConflict {
                        target_package_id: pkg_key.clone(),
                        candidate_version: Some(cand_ver.to_owned()),
                        required_by: dep_pkg.clone(),
                        atom: raw.clone(),
                        constraint: format_atom_constraint(&atom),
                        reason: conflict_reason.clone(),
                    });
                    if satisfied {
                        status = DependencyStatus::Conflict;
                        reason = Some(conflict_reason);
                    }
                }
            } else if !satisfied && status == DependencyStatus::VersionMismatch {
                // Installed version already conflicts with an installed dependent's constraint.
                if dep_installed_ver.is_some() {
                    let constraint = format_atom_constraint(&atom).unwrap_or_else(|| raw.clone());
                    conflicts.push(DependencyConflict {
                        target_package_id: pkg_key.clone(),
                        candidate_version: installed_version.clone(),
                        required_by: dep_pkg.clone(),
                        atom: raw.clone(),
                        constraint: format_atom_constraint(&atom),
                        reason: format!(
                            "installed version {} of {pkg_key} violates {constraint} required by {dep_pkg}",
                            installed_version.as_deref().unwrap_or("none")
                        ),
                    });
                }
            }

            required_by.push(ReverseDependencyEdge {
                package_id: dep_pkg.clone(),
                atom: raw,
                constraint: format_atom_constraint(&atom),
                installed_version: dep_installed_ver,
                satisfied,
                status,
                reason,
            });
        }
    }

    // Check contradictory constraints on the same dependency within this package's own depends
    // (e.g. both ">=android/lsposed-2.0.0" and "<android/lsposed-1.9.0", or installed version
    // satisfies one bound while violating another).
    for (target_id, atoms) in &parsed_atoms_by_target {
        if atoms.len() < 2 {
            continue;
        }
        if has_contradictory_bounds(atoms) {
            let summary = atoms
                .iter()
                .map(|(raw, a)| format_atom_constraint(a).unwrap_or_else(|| raw.clone()))
                .collect::<Vec<_>>()
                .join(" and ");
            let reason = format!("contradictory version constraints on {target_id}: {summary}");
            conflicts.push(DependencyConflict {
                target_package_id: target_id.clone(),
                candidate_version: ctx.vdb.get(target_id).map(|r| r.version.clone()),
                required_by: pkg_key.clone(),
                atom: atoms[0].0.clone(),
                constraint: Some(summary),
                reason: reason.clone(),
            });
            for edge in &mut dependencies {
                if edge.package_id.as_deref() == Some(target_id.as_str()) {
                    edge.satisfied = false;
                    edge.status = DependencyStatus::Conflict;
                    edge.reason = Some(reason.clone());
                }
            }
        }
    }

    // Build transitive topological install/update order + cycle detection.
    let (transitive_order, cycles) = compute_transitive_order(&ctx, &pkg_key, effective_version);

    Ok(PackageDependenciesResult {
        package_id: pkg_key,
        installed_version,
        is_world,
        dependencies,
        required_by,
        transitive_order,
        cycles,
        conflicts,
    })
}

fn has_contradictory_bounds(atoms: &[(String, Atom)]) -> bool {
    use getter_core::update::compare_versions;
    use std::cmp::Ordering;

    for (i, (_, a)) in atoms.iter().enumerate() {
        let Some(va) = a.version.as_deref() else {
            continue;
        };
        for (_, b) in atoms.iter().skip(i + 1) {
            let Some(vb) = b.version.as_deref() else {
                continue;
            };
            let cmp = compare_versions(va, vb);
            let impossible = match (a.op, b.op) {
                // >= va and < vb is impossible if va >= vb
                (VersionOp::GreaterOrEqual, VersionOp::Less) => cmp != Ordering::Less,
                (VersionOp::Less, VersionOp::GreaterOrEqual) => cmp != Ordering::Greater,
                // > va and <= vb is impossible if va >= vb
                (VersionOp::Greater, VersionOp::LessOrEqual) => cmp != Ordering::Less,
                (VersionOp::LessOrEqual, VersionOp::Greater) => cmp != Ordering::Greater,
                // > va and < vb is impossible if va >= vb
                (VersionOp::Greater, VersionOp::Less) => cmp != Ordering::Less,
                (VersionOp::Less, VersionOp::Greater) => cmp != Ordering::Greater,
                // >= va and <= vb is impossible if va > vb
                (VersionOp::GreaterOrEqual, VersionOp::LessOrEqual) => cmp == Ordering::Greater,
                (VersionOp::LessOrEqual, VersionOp::GreaterOrEqual) => cmp == Ordering::Less,
                // = va and = vb is impossible if va != vb
                (VersionOp::Equals, VersionOp::Equals) => va != vb,
                // = va and < vb / <= vb / > vb / >= vb
                (VersionOp::Equals, _) => {
                    !b.matches(&b.package_id, Some(va), b.repository.as_ref())
                }
                (_, VersionOp::Equals) => {
                    !a.matches(&a.package_id, Some(vb), a.repository.as_ref())
                }
                _ => false,
            };
            if impossible {
                return true;
            }
        }
    }
    false
}

fn compute_transitive_order(
    ctx: &DependencyContext,
    root: &str,
    root_version_override: Option<&str>,
) -> (Vec<String>, Vec<Vec<String>>) {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Color {
        Visiting,
        Visited,
    }

    fn dfs(
        ctx: &DependencyContext,
        node: &str,
        version_override: Option<&str>,
        colors: &mut BTreeMap<String, Color>,
        stack: &mut Vec<String>,
        order: &mut Vec<String>,
        cycles: &mut Vec<Vec<String>>,
    ) {
        colors.insert(node.to_owned(), Color::Visiting);
        stack.push(node.to_owned());

        let mut children = BTreeSet::new();
        for raw in ctx.depends_for(node, version_override) {
            if let Ok(atom) = ctx.parse_atom(&raw) {
                children.insert(atom.package_id.to_string());
            }
        }

        for child in children {
            match colors.get(&child).copied() {
                Some(Color::Visiting) => {
                    if let Some(pos) = stack.iter().position(|n| n == &child) {
                        let mut cycle = stack[pos..].to_vec();
                        cycle.push(child);
                        if !cycles.contains(&cycle) {
                            cycles.push(cycle);
                        }
                    }
                }
                Some(Color::Visited) => {}
                None => {
                    dfs(ctx, &child, None, colors, stack, order, cycles);
                }
            }
        }

        stack.pop();
        colors.insert(node.to_owned(), Color::Visited);
        order.push(node.to_owned());
    }

    let mut colors = BTreeMap::new();
    let mut stack = Vec::new();
    let mut order = Vec::new();
    let mut cycles = Vec::new();
    dfs(
        ctx,
        root,
        root_version_override,
        &mut colors,
        &mut stack,
        &mut order,
        &mut cycles,
    );
    (order, cycles)
}

/// Computes unused dependencies (`depclean` / `autoremove`): packages present
/// in VDB that are NOT in `@world` and NOT transitively required by any
/// `@world` package.
///
/// Returned in reverse topological order (dependents before their dependencies)
/// so uninstalling in order is safe.
pub fn autoremove_plan(data_dir: &Path) -> Result<AutoremovePlanResult, DependencyOperationError> {
    let ctx = DependencyContext::load(data_dir)?;

    let mut reachable: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for world_pkg in &ctx.world {
        if reachable.insert(world_pkg.clone()) {
            queue.push_back(world_pkg.clone());
        }
    }

    while let Some(current) = queue.pop_front() {
        for (_, atom) in ctx.parsed_dep_targets(&current) {
            let target = atom.package_id.to_string();
            if reachable.insert(target.clone()) {
                queue.push_back(target);
            }
        }
    }

    let unused_ids: BTreeSet<String> = ctx
        .vdb
        .keys()
        .filter(|pkg_id| !reachable.contains(*pkg_id))
        .cloned()
        .collect();

    let ordered_unused = order_for_removal(&ctx, &unused_ids);

    let unused_dependencies = ordered_unused
        .into_iter()
        .filter_map(|pkg_id| {
            let rec = ctx.vdb.get(&pkg_id)?;
            Some(UnusedDependencyEntry {
                name: ctx.display_name(&pkg_id),
                installed_version: rec.version.clone(),
                repository_id: rec.repository_id.clone(),
                package_id: pkg_id,
                reason: "Not selected in @world and no longer required by any installed package"
                    .to_owned(),
            })
        })
        .collect();

    Ok(AutoremovePlanResult {
        unused_dependencies,
        world_packages: ctx.world.into_iter().collect(),
        vdb_packages: ctx.vdb.keys().cloned().collect(),
    })
}

/// Orders `targets` in reverse topological order (dependents before their
/// dependencies) so removing them in sequence never trips a dependency check.
fn order_for_removal(ctx: &DependencyContext, targets: &BTreeSet<String>) -> Vec<String> {
    let mut visited = BTreeSet::new();
    let mut post_order = Vec::new();

    fn dfs(
        ctx: &DependencyContext,
        node: &str,
        targets: &BTreeSet<String>,
        visited: &mut BTreeSet<String>,
        post_order: &mut Vec<String>,
    ) {
        if !visited.insert(node.to_owned()) {
            return;
        }
        let mut children = BTreeSet::new();
        for (_, atom) in ctx.parsed_dep_targets(node) {
            let target = atom.package_id.to_string();
            if targets.contains(&target) {
                children.insert(target);
            }
        }
        for child in children {
            dfs(ctx, &child, targets, visited, post_order);
        }
        post_order.push(node.to_owned());
    }

    for node in targets {
        dfs(ctx, node, targets, &mut visited, &mut post_order);
    }
    // post_order has dependencies before dependents; reverse so dependents come first.
    post_order.reverse();
    post_order
}

/// Executes autoremove/untracking for selected `package_ids` (or all unused
/// dependencies if `package_ids` is `None` or empty).
///
/// Refuses to remove any package that is in `@world` or still required by
/// another remaining installed package unless `force` is `true`.
pub fn autoremove_execute(
    data_dir: &Path,
    package_ids: Option<&[String]>,
    force: bool,
) -> Result<AutoremoveExecuteResult, DependencyOperationError> {
    let ctx = DependencyContext::load(data_dir)?;

    let targets: BTreeSet<String> = match package_ids {
        Some(ids) if !ids.is_empty() => {
            let mut set = BTreeSet::new();
            for raw in ids {
                let parsed: PackageId = raw
                    .trim()
                    .parse()
                    .map_err(|_| DependencyOperationError::InvalidPackageId(raw.clone()))?;
                set.insert(parsed.to_string());
            }
            set
        }
        _ => {
            let plan = autoremove_plan(data_dir)?;
            plan.unused_dependencies
                .into_iter()
                .map(|e| e.package_id)
                .collect()
        }
    };

    let ordered = order_for_removal(&ctx, &targets);
    let mut remaining_vdb: BTreeSet<String> = ctx.vdb.keys().cloned().collect();

    let mut removed = Vec::new();
    let mut skipped = Vec::new();
    let mut results = Vec::new();

    for pkg_id in ordered {
        let installed_version = ctx.vdb.get(&pkg_id).map(|r| r.version.clone());
        if !remaining_vdb.contains(&pkg_id) {
            let item = AutoremoveItemResult {
                package_id: pkg_id,
                removed: false,
                installed_version,
                reason: Some("package is not installed in VDB".to_owned()),
            };
            skipped.push(item.clone());
            results.push(item);
            continue;
        }

        if !force && ctx.world.contains(&pkg_id) {
            let item = AutoremoveItemResult {
                package_id: pkg_id,
                removed: false,
                installed_version,
                reason: Some("package is manually selected in @world".to_owned()),
            };
            skipped.push(item.clone());
            results.push(item);
            continue;
        }

        if !force {
            let blockers: Vec<String> = remaining_vdb
                .iter()
                .filter(|other| other.as_str() != pkg_id.as_str())
                .filter(|other| {
                    ctx.parsed_dep_targets(other)
                        .into_iter()
                        .any(|(_, atom)| atom.package_id.to_string() == pkg_id)
                })
                .cloned()
                .collect();
            if !blockers.is_empty() {
                let item = AutoremoveItemResult {
                    package_id: pkg_id,
                    removed: false,
                    installed_version,
                    reason: Some(format!("still required by: {}", blockers.join(", "))),
                };
                skipped.push(item.clone());
                results.push(item);
                continue;
            }
        }

        let did_remove = remove_vdb_entry(data_dir, &pkg_id)?;
        if did_remove {
            remaining_vdb.remove(&pkg_id);
            removed.push(pkg_id.clone());
            results.push(AutoremoveItemResult {
                package_id: pkg_id,
                removed: true,
                installed_version,
                reason: None,
            });
        } else {
            let item = AutoremoveItemResult {
                package_id: pkg_id,
                removed: false,
                installed_version,
                reason: Some("package VDB record was already absent".to_owned()),
            };
            skipped.push(item.clone());
            results.push(item);
        }
    }

    Ok(AutoremoveExecuteResult {
        removed,
        skipped,
        results,
    })
}

pub(crate) fn handle_package_dependencies_rpc(data_dir: &Path, id: Value, params: Value) -> String {
    let Some(package_id) = params.get("package_id").and_then(Value::as_str) else {
        return json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32602, "message": "invalid params: 'package_id' string is required" }
        })
        .to_string();
    };
    let candidate_version = params
        .get("candidate_version")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());

    match package_dependencies(data_dir, package_id, candidate_version) {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }).to_string(),
        Err(err) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": err.rpc_code(),
                "message": err.to_string(),
                "data": { "code": err.code() }
            }
        })
        .to_string(),
    }
}

pub(crate) fn handle_autoremove_plan_rpc(data_dir: &Path, id: Value, _params: Value) -> String {
    match autoremove_plan(data_dir) {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }).to_string(),
        Err(err) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": err.rpc_code(),
                "message": err.to_string(),
                "data": { "code": err.code() }
            }
        })
        .to_string(),
    }
}

pub(crate) fn handle_autoremove_rpc(data_dir: &Path, id: Value, params: Value) -> String {
    let package_ids: Option<Vec<String>> = match params.get("package_ids") {
        None | Some(Value::Null) => None,
        Some(Value::Array(items)) => {
            let mut ids = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str() else {
                    return json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": "invalid params: 'package_ids' must be an array of strings" }
                    })
                    .to_string();
                };
                ids.push(s.to_owned());
            }
            Some(ids)
        }
        Some(_) => {
            return json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32602, "message": "invalid params: 'package_ids' must be an array of strings" }
            })
            .to_string();
        }
    };
    let force = params
        .get("force")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    match autoremove_execute(data_dir, package_ids.as_deref(), force) {
        Ok(res) => json!({ "jsonrpc": "2.0", "id": id, "result": res }).to_string(),
        Err(err) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {
                "code": err.rpc_code(),
                "message": err.to_string(),
                "data": { "code": err.code() }
            }
        })
        .to_string(),
    }
}
