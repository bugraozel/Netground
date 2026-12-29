//! Pure-Rust gitoxide bridge for deterministic object bundle export/import, ref updates, and checkout.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use gix::objs::tree::EntryKind;
use gix::objs::Kind;
use gix::prelude::Write as _;
use gix::refs::transaction::{PreviousValue, RefEdit};
use gix::refs::FullName;
use gix::ObjectId;

use crate::worktree::{
    inspect_repo_status, is_worktree_file_modified, load_commit_tree_snapshot, read_head_state,
    rel_string_to_path, scan_worktree_files, stage_worktree_file, write_tree_recursive, HeadState,
    TreeSnapshot,
};
use crate::VcsError;

/// Options controlling safety guards in [`checkout_ref_safely`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SafeCheckoutOptions {
    pub require_fast_forward: bool,
    pub allow_unborn_head: bool,
}

impl Default for SafeCheckoutOptions {
    fn default() -> Self {
        Self {
            require_fast_forward: true,
            allow_unborn_head: false,
        }
    }
}

/// Summary returned by [`checkout_ref_safely`] and [`restore_worktree_to_commit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafeCheckoutOutcome {
    pub previous_head: Option<String>,
    pub new_head: String,
    pub updated_files: usize,
    pub removed_files: usize,
}

const BUNDLE_MAGIC: &[u8; 8] = b"NGOBJ01\0";
const MIN_OBJECT_RECORD_BYTES: usize = 1 + 20 + 1 + 8;
const BASELINE_AUTHOR_NAME: &str = "Netground Baseline";
const BASELINE_AUTHOR_EMAIL: &str = "baseline@netground.local";
const DEFAULT_BASELINE_COMMIT_MSG: &str = "Fresh baseline snapshot";
pub(crate) const MAX_TREE_DEPTH: usize = 256;
pub(crate) const MAX_TREE_ENTRIES: usize = 100_000;

/// Walk all objects reachable from local branches (`refs/heads/*`) and tags (`refs/tags/*`)
/// excluding `known_oids`, and encode them into a deterministic length-prefixed bundle.
///
/// Returns `(bundle_bytes, refs_map, exported_oids)` where `exported_oids` contains the hex OIDs
/// included in `bundle_bytes`.
#[allow(clippy::type_complexity)]
pub fn export_git_objects_bundle(
    repo_path: &Path,
    known_oids: &HashSet<String>,
) -> Result<(Vec<u8>, BTreeMap<String, String>, HashSet<String>), VcsError> {
    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;
    let references = repo
        .references()
        .map_err(|e| VcsError::Git(e.to_string()))?;

    let mut refs_map = BTreeMap::new();
    let mut worklist = Vec::new();

    for item in references
        .local_branches()
        .map_err(|e| VcsError::Git(e.to_string()))?
    {
        let mut r = item.map_err(|e| VcsError::Git(e.to_string()))?;
        let name = ref_name_utf8(r.name().as_bstr().as_ref())?;
        let oid = r
            .follow_to_object()
            .map_err(|e| VcsError::Git(e.to_string()))?
            .detach();
        refs_map.insert(name, oid.to_hex().to_string());
        worklist.push(oid);
    }

    for item in references
        .tags()
        .map_err(|e| VcsError::Git(e.to_string()))?
    {
        let mut r = item.map_err(|e| VcsError::Git(e.to_string()))?;
        let name = ref_name_utf8(r.name().as_bstr().as_ref())?;
        let oid = r
            .follow_to_object()
            .map_err(|e| VcsError::Git(e.to_string()))?
            .detach();
        refs_map.insert(name, oid.to_hex().to_string());
        worklist.push(oid);
    }

    export_git_objects_from_refs(&repo, known_oids, refs_map, worklist)
}

/// Walk objects reachable strictly from the named refs in `allowed_ref_names`
/// (`refs/heads/*` or `refs/tags/*`), excluding `known_oids`, and encode them into a deterministic
/// length-prefixed bundle. Missing refs are ignored; invalid ref names return
/// [`VcsError::InvalidRefName`].
#[allow(clippy::type_complexity)]
pub fn export_git_objects_bundle_for_refs(
    repo_path: &Path,
    known_oids: &HashSet<String>,
    allowed_ref_names: &[String],
) -> Result<(Vec<u8>, BTreeMap<String, String>, HashSet<String>), VcsError> {
    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;
    let mut refs_map = BTreeMap::new();
    let mut worklist = Vec::new();

    for ref_name in allowed_ref_names {
        if !(ref_name.starts_with("refs/heads/") || ref_name.starts_with("refs/tags/"))
            || ref_name.contains('\0')
            || ref_name.contains('\\')
            || ref_name
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(VcsError::InvalidRefName(ref_name.clone()));
        }
        FullName::try_from(ref_name.as_str())
            .map_err(|_| VcsError::InvalidRefName(ref_name.clone()))?;

        let Some(mut r) = repo
            .try_find_reference(ref_name.as_str())
            .map_err(|e| VcsError::Git(e.to_string()))?
        else {
            continue;
        };
        let oid = r
            .follow_to_object()
            .map_err(|e| VcsError::Git(e.to_string()))?
            .detach();
        refs_map.insert(ref_name.clone(), oid.to_hex().to_string());
        worklist.push(oid);
    }

    export_git_objects_from_refs(&repo, known_oids, refs_map, worklist)
}

#[allow(clippy::type_complexity)]
fn export_git_objects_from_refs(
    repo: &gix::Repository,
    known_oids: &HashSet<String>,
    refs_map: BTreeMap<String, String>,
    mut worklist: Vec<ObjectId>,
) -> Result<(Vec<u8>, BTreeMap<String, String>, HashSet<String>), VcsError> {
    let mut visited = HashSet::new();
    let mut objects: BTreeMap<String, (ObjectId, Kind, Vec<u8>)> = BTreeMap::new();

    while let Some(oid) = worklist.pop() {
        if !visited.insert(oid) {
            continue;
        }
        let oid_hex = oid.to_hex().to_string();
        if known_oids.contains(&oid_hex) {
            continue;
        }

        let obj = repo
            .find_object(oid)
            .map_err(|e| VcsError::Git(e.to_string()))?;
        let kind = obj.kind;
        let data = obj.data.clone();

        match kind {
            Kind::Commit => {
                let commit_obj = obj
                    .try_into_commit()
                    .map_err(|e| VcsError::Git(e.to_string()))?;
                let decoded = commit_obj
                    .decode()
                    .map_err(|e| VcsError::Git(e.to_string()))?;
                worklist.push(decoded.tree());
                for parent in decoded.parents() {
                    worklist.push(parent);
                }
            }
            Kind::Tree => {
                let tree_obj = obj
                    .try_into_tree()
                    .map_err(|e| VcsError::Git(e.to_string()))?;
                let decoded = tree_obj
                    .decode()
                    .map_err(|e| VcsError::Git(e.to_string()))?;
                for entry in decoded.entries {
                    if entry.mode.kind() == EntryKind::Commit {
                        continue;
                    }
                    worklist.push(entry.oid.to_owned());
                }
            }
            Kind::Tag => {
                let tag_obj = obj
                    .try_into_tag()
                    .map_err(|e| VcsError::Git(e.to_string()))?;
                let decoded = tag_obj.decode().map_err(|e| VcsError::Git(e.to_string()))?;
                worklist.push(decoded.target());
            }
            Kind::Blob => {}
        }

        objects.insert(oid_hex, (oid, kind, data));
    }

    let (bundle, exported_oids) = encode_objects_bundle(objects)?;
    Ok((bundle, refs_map, exported_oids))
}

/// Build a deterministic, history-free baseline bundle containing a single parentless orphan
/// commit pointing to the active `HEAD` commit's tree (or `branch_ref`/default local branch when
/// `HEAD` is unborn), along with only its reachable tree and blob objects.
///
/// The source repository is never mutated: the orphan commit is serialized in memory with neutral
/// baseline author/committer metadata and zero parent pointers, tags, or unrelated branches.
/// Returns `(Vec::new(), BTreeMap::new(), HashSet::new())` for an unborn repository with no commits.
#[allow(clippy::type_complexity)]
pub fn export_fresh_baseline_bundle(
    repo_path: &Path,
    branch_ref: &str,
    commit_message: &str,
) -> Result<(Vec<u8>, BTreeMap<String, String>, HashSet<String>), VcsError> {
    validate_baseline_branch_ref(branch_ref)?;
    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;
    let Some(source_commit_oid) = resolve_fresh_baseline_source_commit(&repo, branch_ref)? else {
        return Ok((Vec::new(), BTreeMap::new(), HashSet::new()));
    };

    let tree_id = repo
        .find_commit(source_commit_oid)
        .map_err(|e| VcsError::Git(e.to_string()))?
        .tree_id()
        .map_err(|e| VcsError::Git(e.to_string()))?
        .detach();

    let sig = gix::actor::Signature {
        name: BASELINE_AUTHOR_NAME.into(),
        email: BASELINE_AUTHOR_EMAIL.into(),
        time: gix::date::Time {
            seconds: 0,
            offset: 0,
        },
    };
    let message = if commit_message.is_empty() {
        DEFAULT_BASELINE_COMMIT_MSG
    } else {
        commit_message
    };
    let orphan_commit = gix::objs::Commit {
        tree: tree_id,
        parents: Default::default(),
        author: sig.clone(),
        committer: sig,
        encoding: None,
        message: message.into(),
        extra_headers: Vec::new(),
    };
    let mut commit_data = Vec::new();
    gix::objs::WriteTo::write_to(&orphan_commit, &mut commit_data)?;
    let orphan_oid = gix::objs::compute_hash(repo.object_hash(), Kind::Commit, &commit_data)
        .map_err(|e| VcsError::Git(e.to_string()))?;
    let orphan_oid_hex = orphan_oid.to_hex().to_string();

    let mut objects: BTreeMap<String, (ObjectId, Kind, Vec<u8>)> = BTreeMap::new();
    objects.insert(
        orphan_oid_hex.clone(),
        (orphan_oid, Kind::Commit, commit_data),
    );

    let mut visited = HashSet::new();
    let mut worklist = Vec::new();
    let mut entries_seen = 0usize;
    if !tree_id.is_empty_tree() {
        worklist.push((tree_id, 0usize));
    }

    while let Some((oid, depth)) = worklist.pop() {
        if oid.is_empty_tree() || !visited.insert(oid) {
            continue;
        }
        let oid_hex = oid.to_hex().to_string();
        let obj = repo
            .find_object(oid)
            .map_err(|e| VcsError::Git(e.to_string()))?;
        let kind = obj.kind;
        let data = obj.data.clone();

        match kind {
            Kind::Tree => {
                let tree_obj = obj
                    .try_into_tree()
                    .map_err(|e| VcsError::Git(e.to_string()))?;
                let decoded = tree_obj
                    .decode()
                    .map_err(|e| VcsError::Git(e.to_string()))?;
                for entry in decoded.entries {
                    entries_seen = entries_seen
                        .checked_add(1)
                        .ok_or_else(|| VcsError::InvalidPath("tree entry count overflow".into()))?;
                    if entries_seen > MAX_TREE_ENTRIES {
                        return Err(VcsError::InvalidPath(format!(
                            "tree exceeds maximum entry count ({MAX_TREE_ENTRIES})"
                        )));
                    }
                    if entry.mode.kind() == EntryKind::Commit {
                        continue;
                    }
                    let entry_oid = entry.oid.to_owned();
                    if entry_oid.is_empty_tree() {
                        continue;
                    }
                    if entry.mode.kind() == EntryKind::Tree {
                        let next_depth = depth + 1;
                        if next_depth > MAX_TREE_DEPTH {
                            return Err(VcsError::InvalidPath(format!(
                                "tree exceeds maximum nesting depth ({MAX_TREE_DEPTH})"
                            )));
                        }
                        worklist.push((entry_oid, next_depth));
                    } else {
                        worklist.push((entry_oid, depth));
                    }
                }
            }
            Kind::Blob => {}
            Kind::Commit | Kind::Tag => {
                return Err(VcsError::Git(format!(
                    "unexpected {kind:?} object {oid_hex} reachable from baseline tree"
                )));
            }
        }

        objects.insert(oid_hex, (oid, kind, data));
    }

    let (bundle, exported_oids) = encode_objects_bundle(objects)?;
    let mut refs_map = BTreeMap::new();
    refs_map.insert(branch_ref.to_owned(), orphan_oid_hex);
    Ok((bundle, refs_map, exported_oids))
}

/// Return `true` if `ancestor_oid_hex` is a commit reachable as an ancestor of (or equal to)
/// `descendant_ref` in `repo_path`. Returns `Ok(false)` if the OID or ref is missing or unrelated.
pub fn commit_is_ancestor(
    repo_path: &Path,
    ancestor_oid_hex: &str,
    descendant_ref: &str,
) -> Result<bool, VcsError> {
    let Ok(ancestor_oid) = ObjectId::from_hex(ancestor_oid_hex.as_bytes()) else {
        return Ok(false);
    };
    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;
    if ancestor_oid.kind() != repo.object_hash() {
        return Ok(false);
    }
    let Some(mut reference) = repo
        .try_find_reference(descendant_ref)
        .map_err(|e| VcsError::Git(e.to_string()))?
    else {
        return Ok(false);
    };
    let Ok(descendant_commit) = reference.peel_to_commit() else {
        return Ok(false);
    };
    let Some(obj) = repo
        .try_find_object(ancestor_oid)
        .map_err(|e| VcsError::Git(e.to_string()))?
    else {
        return Ok(false);
    };
    if obj.kind != Kind::Commit {
        return Ok(false);
    }
    is_ancestor(&repo, ancestor_oid, descendant_commit.id)
}

fn encode_objects_bundle(
    objects: BTreeMap<String, (ObjectId, Kind, Vec<u8>)>,
) -> Result<(Vec<u8>, HashSet<String>), VcsError> {
    if objects.is_empty() {
        return Ok((Vec::new(), HashSet::new()));
    }

    let mut bundle = Vec::new();
    bundle.extend_from_slice(BUNDLE_MAGIC);
    let count = u32::try_from(objects.len())
        .map_err(|_| VcsError::InvalidBundle("too many objects in bundle".into()))?;
    bundle.extend_from_slice(&count.to_be_bytes());

    let mut exported_oids = HashSet::with_capacity(objects.len());
    for (oid_hex, (oid, kind, data)) in objects {
        let oid_bytes = oid.as_bytes();
        let oid_len = u8::try_from(oid_bytes.len())
            .map_err(|_| VcsError::InvalidBundle("invalid object id length".into()))?;
        bundle.push(oid_len);
        bundle.extend_from_slice(oid_bytes);
        bundle.push(encode_kind(kind));
        bundle.extend_from_slice(&(data.len() as u64).to_be_bytes());
        bundle.extend_from_slice(&data);
        exported_oids.insert(oid_hex);
    }

    Ok((bundle, exported_oids))
}

fn validate_baseline_branch_ref(branch_ref: &str) -> Result<(), VcsError> {
    if !branch_ref.starts_with("refs/heads/")
        || branch_ref == "refs/heads/"
        || branch_ref.contains('\0')
        || branch_ref.contains('\\')
        || branch_ref
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(VcsError::InvalidRefName(branch_ref.to_owned()));
    }
    FullName::try_from(branch_ref).map_err(|_| VcsError::InvalidRefName(branch_ref.to_owned()))?;
    Ok(())
}

fn resolve_fresh_baseline_source_commit(
    repo: &gix::Repository,
    branch_ref: &str,
) -> Result<Option<ObjectId>, VcsError> {
    if let Some(oid) = read_head_state(repo)?.commit_oid {
        return Ok(Some(oid));
    }
    if let Some(mut reference) = repo
        .try_find_reference(branch_ref)
        .map_err(|e| VcsError::Git(e.to_string()))?
    {
        return Ok(Some(
            reference
                .peel_to_commit()
                .map_err(|e| VcsError::Git(e.to_string()))?
                .id,
        ));
    }
    let references = repo
        .references()
        .map_err(|e| VcsError::Git(e.to_string()))?;
    let mut local_branches = BTreeMap::new();
    for item in references
        .local_branches()
        .map_err(|e| VcsError::Git(e.to_string()))?
    {
        let mut r = item.map_err(|e| VcsError::Git(e.to_string()))?;
        let name = ref_name_utf8(r.name().as_bstr().as_ref())?;
        if let Ok(commit) = r.peel_to_commit() {
            local_branches.insert(name, commit.id);
        }
    }
    if let Some(oid) = local_branches.get("refs/heads/main") {
        return Ok(Some(*oid));
    }
    if let Some(oid) = local_branches.get("refs/heads/master") {
        return Ok(Some(*oid));
    }
    Ok(local_branches.into_values().next())
}

/// Validate and import a bundle created by [`export_git_objects_bundle`] into `repo_path`
/// (initializing a new repository if `repo_path` is not yet a Git repository), verifying
/// every object hash and ref name before mutating the ODB or updating refs.
///
/// `refs/heads/<branch>` entries are mapped to `refs/remotes/netground/<branch>` and
/// `refs/tags/<tag>` entries are stored under `refs/tags/<tag>`.
pub fn import_git_objects_bundle(
    repo_path: &Path,
    bundle_bytes: &[u8],
    remote_refs: &BTreeMap<String, String>,
) -> Result<(), VcsError> {
    import_bundle(repo_path, bundle_bytes, remote_refs, false)
}

/// Import only namespaced peer tracking refs. Server imports retain their original allowlist.
pub fn import_p2p_bundle(
    repo_path: &Path,
    bundle_bytes: &[u8],
    remote_refs: &BTreeMap<String, String>,
) -> Result<(), VcsError> {
    import_bundle(repo_path, bundle_bytes, remote_refs, true)
}

fn import_bundle(
    repo_path: &Path,
    bundle_bytes: &[u8],
    remote_refs: &BTreeMap<String, String>,
    p2p: bool,
) -> Result<(), VcsError> {
    let repo = open_or_init_repo(repo_path)?;
    let object_hash = repo.object_hash();

    let parsed_objects = parse_and_verify_bundle(bundle_bytes, object_hash)?;
    let planned_refs = validate_and_map_refs(remote_refs, object_hash, p2p)?;

    let incoming_oids: HashSet<ObjectId> = parsed_objects.iter().map(|obj| obj.oid).collect();
    verify_object_graph_closure(&repo, &parsed_objects, &planned_refs, &incoming_oids)?;

    for obj in parsed_objects {
        if obj.oid.is_empty_tree() || repo.objects.exists_without_refresh(&obj.oid) {
            continue;
        }
        repo.objects
            .write_buf_with_known_id(obj.kind, obj.data, obj.oid)
            .map_err(|e| VcsError::Git(e.to_string()))?;
    }

    if !planned_refs.is_empty() {
        let edits: Vec<RefEdit> = planned_refs
            .into_iter()
            .map(|(name, target_oid)| {
                RefEdit::update(name, target_oid, PreviousValue::Any, "netground fetch")
            })
            .collect();
        edit_refs_with_committer(&repo, edits)?;
    }

    Ok(())
}

/// Safely check out `ref_name`'s peeled commit into `repo_path` without overwriting dirty
/// tracked files, colliding untracked files, or divergent local commits.
///
/// On any mid-checkout filesystem or ref-update failure, modified/removed files are restored and
/// newly created files/directories are removed before returning `Err`.
pub fn checkout_ref_safely(
    repo_path: &Path,
    ref_name: &str,
    opts: SafeCheckoutOptions,
) -> Result<SafeCheckoutOutcome, VcsError> {
    checkout_impl(repo_path, ref_name, opts, None)
}

struct BranchChange<'a> {
    current: &'a str,
    expected_head: &'a str,
    target: FullName,
    expected_tip: Option<&'a str>,
}

/// Switch symbolic HEAD without moving the previous branch. A missing expected
/// tip means create a new branch at the reviewed commit, never replace one.
pub fn switch_local_branch(
    path: &Path,
    current: &str,
    expected_head: &str,
    target: &str,
    expected_tip: Option<&str>,
) -> Result<(), VcsError> {
    if target.is_empty()
        || target.starts_with('-')
        || target.eq_ignore_ascii_case("HEAD")
        || target.eq_ignore_ascii_case(current)
        || target.len() > 200
        || target
            .split('/')
            .any(|part| validate_entry_name(part).is_err())
        || target.chars().any(|c| {
            c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
    {
        return Err(VcsError::InvalidRefName(target.to_owned()));
    }
    let name = format!("refs/heads/{target}");
    let target =
        FullName::try_from(name.as_str()).map_err(|_| VcsError::InvalidRefName(name.clone()))?;
    let change = BranchChange {
        current,
        expected_head,
        target,
        expected_tip,
    };
    let source = if expected_tip.is_some() {
        name
    } else {
        format!("refs/heads/{current}")
    };
    checkout_impl(
        path,
        &source,
        SafeCheckoutOptions {
            require_fast_forward: false,
            allow_unborn_head: false,
        },
        Some(&change),
    )?;
    Ok(())
}

fn checkout_impl(
    repo_path: &Path,
    ref_name: &str,
    opts: SafeCheckoutOptions,
    switch: Option<&BranchChange<'_>>,
) -> Result<SafeCheckoutOutcome, VcsError> {
    // Step A: Refuse dirty worktrees (modified or deleted tracked files) before mutating anything.
    let status = inspect_repo_status(repo_path)?;
    let mut dirty_paths: Vec<String> = status
        .modified
        .into_iter()
        .chain(status.deleted)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !dirty_paths.is_empty() {
        dirty_paths.sort();
        return Err(VcsError::DirtyWorktree { paths: dirty_paths });
    }

    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;
    let workdir = repo
        .workdir()
        .ok_or_else(|| VcsError::Git("cannot checkout into a bare repository".into()))?
        .to_owned();

    // Step B: Resolve HEAD and target commit, enforcing unborn-HEAD and fast-forward guards.
    let head = read_head_state(&repo)?;
    if head.commit_oid.is_none() && !opts.allow_unborn_head {
        return Err(VcsError::Git("cannot checkout onto an unborn HEAD".into()));
    }

    let mut reference = repo
        .find_reference(ref_name)
        .map_err(|e| VcsError::Git(e.to_string()))?;
    let target_commit = reference
        .peel_to_commit()
        .map_err(|e| VcsError::Git(e.to_string()))?;
    let target_oid = target_commit.id;
    let previous_head = head.commit_oid.map(|oid| oid.to_hex().to_string());
    let new_head = target_oid.to_hex().to_string();

    if let Some(change) = switch {
        if head.branch.as_deref() != Some(change.current)
            || previous_head.as_deref() != Some(change.expected_head)
            || new_head != change.expected_tip.unwrap_or(change.expected_head)
        {
            return Err(VcsError::Git("branch changed during review".into()));
        }
        if !status.untracked.is_empty() {
            return Err(VcsError::DirtyWorktree {
                paths: status.untracked,
            });
        }
        if repo.git_dir().join("index.lock").exists()
            || repo.git_dir().join("worktrees").exists()
            || (new_head != change.expected_head && repo.git_dir().join("index").exists())
        {
            return Err(VcsError::Git(
                "external Git index or linked worktree requires Git checkout".into(),
            ));
        }
    }

    if opts.require_fast_forward {
        if let Some(local_oid) = head.commit_oid {
            if local_oid != target_oid && !is_ancestor(&repo, local_oid, target_oid)? {
                return Err(VcsError::NonFastForward {
                    local_head: local_oid.to_hex().to_string(),
                    remote_head: new_head,
                });
            }
        }
    }

    let old_snapshot = match head.commit_oid {
        Some(oid) => load_commit_tree_snapshot(&repo, oid)?,
        None => TreeSnapshot::default(),
    };
    let target_snapshot = load_commit_tree_snapshot(&repo, target_oid)?;

    // Step C: Reject symlinks in incoming/removed paths and colliding untracked files.
    let to_remove: Vec<String> = old_snapshot
        .files
        .keys()
        .filter(|rel| !target_snapshot.files.contains_key(*rel))
        .cloned()
        .collect();
    let to_remove_norm: HashSet<String> =
        to_remove.iter().map(|rel| normalize_fs_key(rel)).collect();
    let to_write: Vec<(String, EntryKind, ObjectId)> = target_snapshot
        .files
        .iter()
        .filter(|(rel, entry)| {
            old_snapshot.files.get(*rel) != Some(*entry)
                || to_remove_norm.contains(&normalize_fs_key(rel))
        })
        .map(|(rel, (kind, oid))| (rel.clone(), *kind, *oid))
        .collect();

    for rel in target_snapshot.files.keys() {
        ensure_no_symlink_components(&workdir, &rel_string_to_path(rel))?;
    }
    for rel in &to_remove {
        ensure_no_symlink_components(&workdir, &rel_string_to_path(rel))?;
    }

    let collisions = find_untracked_collisions(&status.untracked, &target_snapshot.files);
    if !collisions.is_empty() {
        return Err(VcsError::UntrackedCollision { paths: collisions });
    }

    // Step D & E: Apply removals/writes with disk-backed rollback journal, then advance HEAD.
    let updated_files = to_write.len();
    let removed_files = to_remove.len();
    apply_snapshot_and_advance_head(
        &repo, &workdir, &head, target_oid, &to_remove, &to_write, switch,
    )?;

    Ok(SafeCheckoutOutcome {
        previous_head,
        new_head,
        updated_files,
        removed_files,
    })
}

/// Restore `repo_path`'s working tree and `HEAD` to `target_commit_oid`.
///
/// When `create_safety_backup_commit` is `true` and the worktree has local changes, snapshots the
/// full working tree onto `refs/netground/undo/<timestamp_ms>` first so no edits are lost, and
/// removes untracked files absent from `target_commit_oid`. When `false`, non-colliding untracked
/// files are left alone and colliding untracked files return [`VcsError::UntrackedCollision`].
pub fn restore_worktree_to_commit(
    repo_path: &Path,
    target_commit_oid: &str,
    create_safety_backup_commit: bool,
) -> Result<SafeCheckoutOutcome, VcsError> {
    if target_commit_oid.is_empty() || target_commit_oid.contains('\0') {
        return Err(VcsError::Git(format!(
            "invalid commit revision: {target_commit_oid:?}"
        )));
    }

    let status = inspect_repo_status(repo_path)?;
    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;
    let workdir = repo
        .workdir()
        .ok_or_else(|| VcsError::Git("cannot checkout into a bare repository".into()))?
        .to_owned();

    let target_id = repo
        .rev_parse_single(target_commit_oid)
        .map_err(|e| VcsError::Git(format!("cannot resolve commit {target_commit_oid:?}: {e}")))?;
    let target_commit = target_id
        .object()
        .map_err(|e| VcsError::Git(e.to_string()))?
        .peel_to_commit()
        .map_err(|e| {
            VcsError::Git(format!(
                "revision {target_commit_oid:?} is not a commit: {e}"
            ))
        })?;
    let target_oid = target_commit.id;

    let head = read_head_state(&repo)?;
    let old_snapshot = match head.commit_oid {
        Some(oid) => load_commit_tree_snapshot(&repo, oid)?,
        None => TreeSnapshot::default(),
    };
    let target_snapshot = load_commit_tree_snapshot(&repo, target_oid)?;

    for rel in target_snapshot.files.keys() {
        ensure_no_symlink_components(&workdir, &rel_string_to_path(rel))?;
    }
    for rel in old_snapshot.files.keys() {
        ensure_no_symlink_components(&workdir, &rel_string_to_path(rel))?;
    }

    if !create_safety_backup_commit {
        let collisions = find_untracked_collisions(&status.untracked, &target_snapshot.files);
        if !collisions.is_empty() {
            return Err(VcsError::UntrackedCollision { paths: collisions });
        }
    }

    let has_local_changes =
        !status.modified.is_empty() || !status.deleted.is_empty() || !status.untracked.is_empty();
    if create_safety_backup_commit && has_local_changes {
        create_undo_safety_commit(&repo, &workdir, &head, &old_snapshot)?;
    }

    let mut to_remove_set: BTreeSet<String> = old_snapshot
        .files
        .keys()
        .filter(|rel| !target_snapshot.files.contains_key(*rel))
        .cloned()
        .collect();
    if create_safety_backup_commit {
        for rel in &status.untracked {
            if !target_snapshot.files.contains_key(rel) {
                ensure_no_symlink_components(&workdir, &rel_string_to_path(rel))?;
                to_remove_set.insert(rel.clone());
            }
        }
    }
    let to_remove: Vec<String> = to_remove_set.into_iter().collect();
    let to_remove_norm: HashSet<String> =
        to_remove.iter().map(|rel| normalize_fs_key(rel)).collect();

    let object_hash = repo.object_hash();
    let mut to_write = Vec::new();
    for (rel, (kind, oid)) in &target_snapshot.files {
        let abs_path = workdir.join(rel_string_to_path(rel));
        let needs_write = to_remove_norm.contains(&normalize_fs_key(rel))
            || match std::fs::symlink_metadata(&abs_path) {
                Ok(_) => is_worktree_file_modified(&repo, object_hash, &abs_path, *kind, *oid)?,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
                Err(err) => return Err(VcsError::Io(err)),
            };
        if needs_write {
            to_write.push((rel.clone(), *kind, *oid));
        }
    }

    let updated_files = to_write.len();
    let removed_files = to_remove.len();
    apply_snapshot_and_advance_head(
        &repo, &workdir, &head, target_oid, &to_remove, &to_write, None,
    )?;

    Ok(SafeCheckoutOutcome {
        previous_head: head.commit_oid.map(|oid| oid.to_hex().to_string()),
        new_head: target_oid.to_hex().to_string(),
        updated_files,
        removed_files,
    })
}

/// Materialize all files from `ref_name`'s peeled commit tree into `repo_path`'s working tree,
/// rejecting path traversal components, `.git` entries, Windows drive separators, and symlinks.
///
/// Delegates to [`checkout_ref_safely`] with `allow_unborn_head: true` and
/// `require_fast_forward: false`. Returns the checked-out commit OID as a lowercase hex string.
pub fn checkout_ref_to_worktree(repo_path: &Path, ref_name: &str) -> Result<String, VcsError> {
    let outcome = checkout_ref_safely(
        repo_path,
        ref_name,
        SafeCheckoutOptions {
            require_fast_forward: false,
            allow_unborn_head: true,
        },
    )?;
    Ok(outcome.new_head)
}

fn edit_refs_with_committer(repo: &gix::Repository, edits: Vec<RefEdit>) -> Result<(), VcsError> {
    let fallback_sig = gix::actor::Signature {
        name: "Netground".into(),
        email: "netground@local".into(),
        time: gix::date::Time {
            seconds: 0,
            offset: 0,
        },
    };
    let mut time_buf = Default::default();
    let committer = match repo
        .committer()
        .transpose()
        .map_err(|e| VcsError::Git(e.to_string()))?
    {
        Some(sig) => sig,
        None => fallback_sig.to_ref(&mut time_buf),
    };
    repo.edit_references_as(edits, Some(committer))
        .map_err(|e| VcsError::Git(e.to_string()))?;
    Ok(())
}

fn is_ancestor(
    repo: &gix::Repository,
    ancestor: ObjectId,
    descendant: ObjectId,
) -> Result<bool, VcsError> {
    if ancestor == descendant {
        return Ok(true);
    }
    let mut queue = VecDeque::from([descendant]);
    let mut visited = HashSet::from([descendant]);
    while let Some(oid) = queue.pop_front() {
        let commit = repo
            .find_commit(oid)
            .map_err(|e| VcsError::Git(e.to_string()))?;
        let decoded = commit.decode().map_err(|e| VcsError::Git(e.to_string()))?;
        for parent in decoded.parents() {
            if parent == ancestor {
                return Ok(true);
            }
            if visited.insert(parent) {
                queue.push_back(parent);
            }
        }
    }
    Ok(false)
}

fn normalize_fs_key(rel: &str) -> String {
    #[cfg(windows)]
    {
        rel.to_lowercase()
    }
    #[cfg(not(windows))]
    {
        rel.to_owned()
    }
}

fn find_untracked_collisions(
    untracked: &[String],
    target_files: &BTreeMap<String, (EntryKind, ObjectId)>,
) -> Vec<String> {
    if untracked.is_empty() || target_files.is_empty() {
        return Vec::new();
    }
    let mut target_norm = HashSet::with_capacity(target_files.len());
    let mut target_ancestors = HashSet::new();
    for t in target_files.keys() {
        let norm = normalize_fs_key(t);
        let mut cursor = norm.as_str();
        while let Some(slash) = cursor.rfind('/') {
            let parent = &cursor[..slash];
            if !target_ancestors.insert(parent.to_owned()) {
                break;
            }
            cursor = parent;
        }
        target_norm.insert(norm);
    }

    let mut collisions = BTreeSet::new();
    for u in untracked {
        let norm = normalize_fs_key(u);
        if target_norm.contains(&norm) || target_ancestors.contains(&norm) {
            collisions.insert(u.clone());
            continue;
        }
        let mut cursor = norm.as_str();
        while let Some(slash) = cursor.rfind('/') {
            let parent = &cursor[..slash];
            if target_norm.contains(parent) {
                collisions.insert(u.clone());
                break;
            }
            cursor = parent;
        }
    }
    collisions.into_iter().collect()
}

struct BackupEntry {
    rel_buf: PathBuf,
    backup_path: PathBuf,
    #[cfg(unix)]
    mode: u32,
}

struct RollbackJournal {
    dir: PathBuf,
    rollback_root: PathBuf,
    netground_dir: PathBuf,
    had_netground_dir: bool,
    had_rollback_root: bool,
}

fn inspect_journal_dir(path: &Path, label: &str) -> Result<bool, VcsError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if is_symlink_or_reparse_point(&meta) {
                return Err(VcsError::InvalidPath(format!(
                    "refusing to use symlink or reparse point for {label}: {}",
                    path.display()
                )));
            }
            if !meta.is_dir() {
                return Err(VcsError::InvalidPath(format!(
                    "{label} exists and is not a directory: {}",
                    path.display()
                )));
            }
            Ok(true)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(VcsError::Io(err)),
    }
}

impl RollbackJournal {
    fn create(workdir: &Path) -> Result<Self, VcsError> {
        let netground_dir = workdir.join(".netground");
        let had_netground_dir = inspect_journal_dir(&netground_dir, ".netground")?;
        if !had_netground_dir {
            std::fs::create_dir(&netground_dir)?;
        }

        let rollback_root = netground_dir.join("checkout-rollback");
        let had_rollback_root =
            match inspect_journal_dir(&rollback_root, ".netground/checkout-rollback") {
                Ok(exists) => exists,
                Err(err) => {
                    if !had_netground_dir {
                        let _ = std::fs::remove_dir(&netground_dir);
                    }
                    return Err(err);
                }
            };
        if !had_rollback_root {
            if let Err(err) = std::fs::create_dir(&rollback_root) {
                if !had_netground_dir {
                    let _ = std::fs::remove_dir(&netground_dir);
                }
                return Err(VcsError::Io(err));
            }
        }

        let dir = rollback_root.join(uuid::Uuid::new_v4().to_string());
        if let Err(err) = std::fs::create_dir(&dir) {
            if !had_rollback_root {
                let _ = std::fs::remove_dir(&rollback_root);
            }
            if !had_netground_dir {
                let _ = std::fs::remove_dir(&netground_dir);
            }
            return Err(VcsError::Io(err));
        }

        Ok(Self {
            dir,
            rollback_root,
            netground_dir,
            had_netground_dir,
            had_rollback_root,
        })
    }
}

impl Drop for RollbackJournal {
    fn drop(&mut self) {
        if let Ok(meta) = std::fs::symlink_metadata(&self.dir) {
            if !is_symlink_or_reparse_point(&meta) && meta.is_dir() {
                let _ = std::fs::remove_dir_all(&self.dir);
            }
        }
        if !self.had_rollback_root {
            let _ = std::fs::remove_dir(&self.rollback_root);
        }
        if !self.had_netground_dir {
            let _ = std::fs::remove_dir(&self.netground_dir);
        }
    }
}

fn apply_snapshot_and_advance_head(
    repo: &gix::Repository,
    workdir: &Path,
    head: &HeadState,
    target_oid: ObjectId,
    to_remove: &[String],
    to_write: &[(String, EntryKind, ObjectId)],
    switch: Option<&BranchChange<'_>>,
) -> Result<(), VcsError> {
    if !to_remove.is_empty() || !to_write.is_empty() {
        let journal = RollbackJournal::create(workdir)?;
        let mut backups: Vec<BackupEntry> = Vec::new();
        let mut backed_up_by_key: HashMap<String, PathBuf> = HashMap::new();
        let mut next_backup_idx = 0usize;

        for rel in to_remove {
            let rel_buf = rel_string_to_path(rel);
            let norm_key = normalize_fs_key(rel);
            if backed_up_by_key.contains_key(&norm_key) {
                continue;
            }
            backup_regular_file(
                workdir,
                &rel_buf,
                norm_key,
                &journal.dir,
                &mut next_backup_idx,
                &mut backups,
                &mut backed_up_by_key,
            )?;
        }
        for (rel, _, _) in to_write {
            let rel_buf = rel_string_to_path(rel);
            let norm_key = normalize_fs_key(rel);
            if backed_up_by_key.contains_key(&norm_key) {
                continue;
            }
            backup_regular_file(
                workdir,
                &rel_buf,
                norm_key,
                &journal.dir,
                &mut next_backup_idx,
                &mut backups,
                &mut backed_up_by_key,
            )?;
        }

        let mut created_files: Vec<PathBuf> = Vec::new();
        let mut written_case_variants: Vec<PathBuf> = Vec::new();
        let mut created_dirs: Vec<PathBuf> = Vec::new();

        let apply_result: Result<(), VcsError> = (|| {
            for rel in to_remove {
                let rel_buf = rel_string_to_path(rel);
                ensure_no_symlink_components(workdir, &rel_buf)?;
                let dest = workdir.join(&rel_buf);
                match std::fs::remove_file(&dest) {
                    Ok(()) => prune_empty_dirs(workdir, &dest),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => return Err(VcsError::Io(err)),
                }
            }

            for (rel, kind, oid) in to_write {
                let rel_buf = rel_string_to_path(rel);
                ensure_no_symlink_components(workdir, &rel_buf)?;
                let dest = workdir.join(&rel_buf);
                if let Some(parent) = dest.parent() {
                    create_missing_dirs_tracked(parent, &mut created_dirs)?;
                }
                let blob = repo
                    .find_blob(*oid)
                    .map_err(|e| VcsError::Git(e.to_string()))?;
                let norm_key = normalize_fs_key(rel);
                let orig_backup_rel = backed_up_by_key.get(&norm_key);
                let existed_at_all = match std::fs::symlink_metadata(&dest) {
                    Ok(_) => true,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
                    Err(err) => return Err(VcsError::Io(err)),
                };
                if orig_backup_rel.is_none() && !existed_at_all {
                    created_files.push(rel_buf.clone());
                } else if orig_backup_rel.is_some_and(|orig| orig != &rel_buf) {
                    written_case_variants.push(rel_buf.clone());
                }
                std::fs::write(&dest, &blob.data)?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mut perms = std::fs::metadata(&dest)?.permissions();
                    perms.set_mode(if *kind == EntryKind::BlobExecutable {
                        0o755
                    } else {
                        0o644
                    });
                    std::fs::set_permissions(&dest, perms)?;
                }
                #[cfg(not(unix))]
                let _ = kind;
            }

            advance_head_ref(repo, head, target_oid, switch)?;
            Ok(())
        })();

        if let Err(orig_err) = apply_result {
            let mut rollback_errors = Vec::new();
            for rel_buf in created_files
                .iter()
                .rev()
                .chain(written_case_variants.iter().rev())
            {
                let dest = workdir.join(rel_buf);
                if let Ok(meta) = std::fs::symlink_metadata(&dest) {
                    if !is_symlink_or_reparse_point(&meta) && meta.is_file() {
                        if let Err(err) = std::fs::remove_file(&dest) {
                            rollback_errors.push(format!("{}: {err}", rel_buf.display()));
                        }
                    }
                }
            }
            for dir in created_dirs.iter().rev() {
                let _ = std::fs::remove_dir(dir);
            }
            for entry in backups.iter().rev() {
                if let Err(err) = restore_backup_file(workdir, entry) {
                    rollback_errors.push(format!("{}: {err}", entry.rel_buf.display()));
                }
            }
            if !rollback_errors.is_empty() {
                return Err(VcsError::Git(format!(
                    "{orig_err} (rollback partially failed: {})",
                    rollback_errors.join("; ")
                )));
            }
            return Err(orig_err);
        }
        return Ok(());
    }

    advance_head_ref(repo, head, target_oid, switch)?;
    Ok(())
}

fn backup_regular_file(
    workdir: &Path,
    rel_buf: &Path,
    norm_key: String,
    journal_dir: &Path,
    next_idx: &mut usize,
    backups: &mut Vec<BackupEntry>,
    backed_up_by_key: &mut HashMap<String, PathBuf>,
) -> Result<(), VcsError> {
    let dest = workdir.join(rel_buf);
    let meta = match std::fs::symlink_metadata(&dest) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(VcsError::Io(err)),
    };
    if is_symlink_or_reparse_point(&meta) {
        return Err(VcsError::InvalidPath(format!(
            "refusing to traverse symlink or reparse point during checkout: {}",
            rel_buf.display()
        )));
    }
    if !meta.is_file() {
        return Ok(());
    }
    let backup_path = journal_dir.join(format!("{}.bak", *next_idx));
    *next_idx += 1;
    std::fs::copy(&dest, &backup_path)?;
    #[cfg(unix)]
    let mode = {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode()
    };
    backups.push(BackupEntry {
        rel_buf: rel_buf.to_path_buf(),
        backup_path,
        #[cfg(unix)]
        mode,
    });
    backed_up_by_key.insert(norm_key, rel_buf.to_path_buf());
    Ok(())
}

fn restore_backup_file(workdir: &Path, entry: &BackupEntry) -> Result<(), VcsError> {
    ensure_no_symlink_components(workdir, &entry.rel_buf)?;
    let dest = workdir.join(&entry.rel_buf);
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::copy(&entry.backup_path, &dest)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&dest)?.permissions();
        perms.set_mode(entry.mode);
        std::fs::set_permissions(&dest, perms)?;
    }
    Ok(())
}

fn create_missing_dirs_tracked(
    target_dir: &Path,
    created_dirs: &mut Vec<PathBuf>,
) -> Result<(), VcsError> {
    let mut missing = Vec::new();
    let mut cur = target_dir;
    while !cur.exists() {
        missing.push(cur.to_path_buf());
        match cur.parent() {
            Some(p) => cur = p,
            None => break,
        }
    }
    for dir in missing.into_iter().rev() {
        std::fs::create_dir(&dir)?;
        created_dirs.push(dir);
    }
    Ok(())
}

fn prune_empty_dirs(workdir: &Path, file_path: &Path) {
    let mut dir = file_path.parent();
    while let Some(current) = dir {
        if current == workdir || !current.starts_with(workdir) {
            break;
        }
        if let Some(name) = current.file_name().and_then(|n| n.to_str()) {
            if is_internal_repo_entry(name) {
                break;
            }
        }
        if std::fs::remove_dir(current).is_err() {
            break;
        }
        dir = current.parent();
    }
}

fn advance_head_ref(
    repo: &gix::Repository,
    head: &HeadState,
    target_oid: ObjectId,
    switch: Option<&BranchChange<'_>>,
) -> Result<(), VcsError> {
    if let Some(change) = switch {
        use gix::refs::Target;
        let old = FullName::try_from(head.target_ref.as_str())
            .map_err(|_| VcsError::InvalidRefName(head.target_ref.clone()))?;
        let tip = head
            .commit_oid
            .ok_or_else(|| VcsError::Git("missing branch tip".into()))?;
        let expected = if change.expected_tip.is_some() {
            PreviousValue::ExistingMustMatch(Target::Object(target_oid))
        } else {
            PreviousValue::MustNotExist
        };
        let symbolic =
            FullName::try_from("HEAD").map_err(|_| VcsError::InvalidRefName("HEAD".into()))?;
        return edit_refs_with_committer(
            repo,
            vec![
                RefEdit::update(
                    old.clone(),
                    tip,
                    PreviousValue::ExistingMustMatch(Target::Object(tip)),
                    "verify source branch",
                ),
                RefEdit::update(
                    change.target.clone(),
                    target_oid,
                    expected,
                    "netground branch",
                ),
                RefEdit::update(
                    symbolic,
                    Target::Symbolic(change.target.clone()),
                    PreviousValue::ExistingMustMatch(Target::Symbolic(old)),
                    "netground switch",
                ),
            ],
        );
    }
    if head.commit_oid == Some(target_oid) {
        return Ok(());
    }
    let full_name = FullName::try_from(head.target_ref.as_str())
        .map_err(|_| VcsError::InvalidRefName(head.target_ref.clone()))?;
    let previous = match head.commit_oid {
        Some(prev_oid) => PreviousValue::ExistingMustMatch(gix::refs::Target::Object(prev_oid)),
        None => PreviousValue::MustNotExist,
    };
    let edit = RefEdit::update(full_name, target_oid, previous, "netground checkout");
    edit_refs_with_committer(repo, vec![edit])
}

fn create_undo_safety_commit(
    repo: &gix::Repository,
    workdir: &Path,
    head: &HeadState,
    old_snapshot: &TreeSnapshot,
) -> Result<ObjectId, VcsError> {
    let wt_files = scan_worktree_files(workdir, &old_snapshot.gitlinks, true)?;
    let object_hash = repo.object_hash();
    let mut snapshot_files = BTreeMap::new();
    for (rel, abs_path) in wt_files {
        let rel_buf = rel_string_to_path(&rel);
        ensure_no_symlink_components(workdir, &rel_buf)?;
        let (kind, oid) =
            stage_worktree_file(repo, object_hash, &abs_path, old_snapshot.files.get(&rel))?;
        snapshot_files.insert(rel, (kind, oid));
    }
    let tree_id = write_tree_recursive(repo, &snapshot_files, &old_snapshot.gitlinks)?;
    let now_dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let mut ts_ms = now_dur.as_millis();
    let undo_ref = loop {
        let candidate = format!("refs/netground/undo/{ts_ms}");
        if repo
            .try_find_reference(candidate.as_str())
            .map_err(|e| VcsError::Git(e.to_string()))?
            .is_none()
        {
            break candidate;
        }
        ts_ms = ts_ms.saturating_add(1);
    };
    let fallback_sig = gix::actor::Signature {
        name: "Netground".into(),
        email: "netground@local".into(),
        time: gix::date::Time {
            seconds: i64::try_from(now_dur.as_secs()).unwrap_or(0),
            offset: 0,
        },
    };
    let mut time_buf = Default::default();
    let committer = match repo
        .committer()
        .transpose()
        .map_err(|e| VcsError::Git(e.to_string()))?
    {
        Some(sig) => sig,
        None => fallback_sig.to_ref(&mut time_buf),
    };
    let parents: Vec<ObjectId> = head.commit_oid.into_iter().collect();
    let commit_id = repo
        .commit_as(
            committer,
            committer,
            undo_ref.as_str(),
            "netground undo safety snapshot",
            tree_id,
            parents,
        )
        .map_err(|e| VcsError::Git(e.to_string()))?
        .detach();
    Ok(commit_id)
}

fn open_or_init_repo(repo_path: &Path) -> Result<gix::Repository, VcsError> {
    if repo_path.join(".git").exists() || repo_path.join("HEAD").exists() {
        gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))
    } else {
        std::fs::create_dir_all(repo_path)?;
        gix::init(repo_path).map_err(|e| VcsError::Git(e.to_string()))
    }
}

struct ParsedObject<'a> {
    oid: ObjectId,
    kind: Kind,
    data: &'a [u8],
}

fn parse_and_verify_bundle(
    bundle_bytes: &[u8],
    object_hash: gix::hash::Kind,
) -> Result<Vec<ParsedObject<'_>>, VcsError> {
    if bundle_bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bundle_bytes.len() < BUNDLE_MAGIC.len() + 4 || &bundle_bytes[..8] != BUNDLE_MAGIC {
        return Err(VcsError::InvalidBundle("invalid bundle header".into()));
    }

    let mut pos = BUNDLE_MAGIC.len();
    let count =
        u32::from_be_bytes(bundle_bytes[pos..pos + 4].try_into().expect("4-byte slice")) as usize;
    pos += 4;

    let expected_oid_len = object_hash.len_in_bytes();
    let mut seen_oids = HashSet::new();
    let max_possible = (bundle_bytes.len() - pos) / MIN_OBJECT_RECORD_BYTES;
    let mut parsed = Vec::with_capacity(count.min(max_possible));

    for _ in 0..count {
        if pos >= bundle_bytes.len() {
            return Err(VcsError::InvalidBundle("unexpected end of bundle".into()));
        }
        let oid_len = bundle_bytes[pos] as usize;
        pos += 1;
        if oid_len != expected_oid_len {
            return Err(VcsError::InvalidBundle(format!(
                "unexpected object id length {oid_len} (expected {expected_oid_len})"
            )));
        }
        if bundle_bytes.len() - pos < oid_len + 1 + 8 {
            return Err(VcsError::InvalidBundle("truncated object header".into()));
        }
        let oid = ObjectId::try_from(&bundle_bytes[pos..pos + oid_len])
            .map_err(|e| VcsError::InvalidBundle(format!("invalid object id bytes: {e}")))?;
        pos += oid_len;

        let kind = decode_kind(bundle_bytes[pos])?;
        pos += 1;

        let data_len_u64 =
            u64::from_be_bytes(bundle_bytes[pos..pos + 8].try_into().expect("8-byte slice"));
        pos += 8;
        let data_len = usize::try_from(data_len_u64)
            .map_err(|_| VcsError::InvalidBundle("object payload length overflow".into()))?;
        if bundle_bytes.len() - pos < data_len {
            return Err(VcsError::InvalidBundle("truncated object payload".into()));
        }
        let data = &bundle_bytes[pos..pos + data_len];
        pos += data_len;

        let actual_oid = gix::objs::compute_hash(object_hash, kind, data)
            .map_err(|e| VcsError::Git(e.to_string()))?;
        if actual_oid != oid {
            return Err(VcsError::ObjectIdMismatch {
                expected: oid.to_hex().to_string(),
                actual: actual_oid.to_hex().to_string(),
            });
        }
        if !seen_oids.insert(oid) {
            return Err(VcsError::InvalidBundle(format!(
                "duplicate object id {} in bundle",
                oid.to_hex()
            )));
        }
        parsed.push(ParsedObject { oid, kind, data });
    }

    if pos != bundle_bytes.len() {
        return Err(VcsError::InvalidBundle(
            "trailing bytes after bundle".into(),
        ));
    }

    Ok(parsed)
}

fn validate_and_map_refs(
    remote_refs: &BTreeMap<String, String>,
    object_hash: gix::hash::Kind,
    p2p: bool,
) -> Result<Vec<(FullName, ObjectId)>, VcsError> {
    let mut mapped = Vec::with_capacity(remote_refs.len());
    for (raw_name, oid_hex) in remote_refs {
        if raw_name.contains('\0')
            || raw_name.contains('\\')
            || raw_name
                .split('/')
                .any(|seg| seg.is_empty() || seg == "." || seg == "..")
        {
            return Err(VcsError::InvalidRefName(raw_name.clone()));
        }
        FullName::try_from(raw_name.as_str())
            .map_err(|_| VcsError::InvalidRefName(raw_name.clone()))?;

        let target_name = if p2p {
            if !raw_name.starts_with("refs/remotes/p2p/") {
                return Err(VcsError::InvalidRefName(raw_name.clone()));
            }
            raw_name.clone()
        } else if let Some(branch) = raw_name.strip_prefix("refs/heads/") {
            format!("refs/remotes/netground/{branch}")
        } else if let Some(tag) = raw_name.strip_prefix("refs/tags/") {
            format!("refs/tags/{tag}")
        } else if raw_name.starts_with("refs/remotes/netground/") {
            raw_name.clone()
        } else {
            return Err(VcsError::InvalidRefName(raw_name.clone()));
        };

        let full_name = FullName::try_from(target_name.as_str())
            .map_err(|_| VcsError::InvalidRefName(raw_name.clone()))?;
        let oid = ObjectId::from_hex(oid_hex.as_bytes())
            .map_err(|_| VcsError::InvalidBundle(format!("invalid ref target oid: {oid_hex}")))?;
        if oid.kind() != object_hash {
            return Err(VcsError::InvalidBundle(format!(
                "ref target oid hash mismatch for {raw_name}"
            )));
        }
        mapped.push((full_name, oid));
    }
    Ok(mapped)
}

pub(crate) fn collect_tree_entries(
    repo: &gix::Repository,
    root_tree: gix::Tree<'_>,
    out: &mut Vec<(PathBuf, EntryKind, ObjectId)>,
    include_gitlinks: bool,
) -> Result<(), VcsError> {
    let mut stack = vec![(root_tree.id, PathBuf::new(), 0usize)];
    let mut entries_seen = 0usize;

    while let Some((tree_id, prefix, depth)) = stack.pop() {
        let tree = repo
            .find_tree(tree_id)
            .map_err(|e| VcsError::Git(e.to_string()))?;
        let decoded = tree.decode().map_err(|e| VcsError::Git(e.to_string()))?;
        let mut subtrees = Vec::new();

        for entry in decoded.entries {
            entries_seen = entries_seen
                .checked_add(1)
                .ok_or_else(|| VcsError::InvalidPath("tree entry count overflow".into()))?;
            if entries_seen > MAX_TREE_ENTRIES {
                return Err(VcsError::InvalidPath(format!(
                    "tree exceeds maximum entry count ({MAX_TREE_ENTRIES})"
                )));
            }
            let name = std::str::from_utf8(entry.filename.as_ref())
                .map_err(|_| VcsError::InvalidPath("non-UTF-8 filename in tree".into()))?;
            validate_entry_name(name)?;
            let rel_path = prefix.join(name);
            let kind = entry.mode.kind();
            match kind {
                EntryKind::Blob | EntryKind::BlobExecutable => {
                    out.push((rel_path, kind, entry.oid.to_owned()));
                }
                EntryKind::Tree => {
                    let next_depth = depth + 1;
                    if next_depth > MAX_TREE_DEPTH {
                        return Err(VcsError::InvalidPath(format!(
                            "tree exceeds maximum nesting depth ({MAX_TREE_DEPTH})"
                        )));
                    }
                    subtrees.push((entry.oid.to_owned(), rel_path, next_depth));
                }
                EntryKind::Commit => {
                    if include_gitlinks {
                        out.push((rel_path, kind, entry.oid.to_owned()));
                    }
                }
                EntryKind::Link => {
                    return Err(VcsError::InvalidPath(format!(
                        "symlink entries are not supported during checkout: {name}"
                    )));
                }
            }
        }

        for sub in subtrees.into_iter().rev() {
            stack.push(sub);
        }
    }
    Ok(())
}

fn verify_object_graph_closure(
    repo: &gix::Repository,
    parsed_objects: &[ParsedObject<'_>],
    planned_refs: &[(FullName, ObjectId)],
    incoming_oids: &HashSet<ObjectId>,
) -> Result<(), VcsError> {
    let ensure_present = |dep: ObjectId, context: &str| -> Result<(), VcsError> {
        if dep.is_empty_tree() || incoming_oids.contains(&dep) || repo.has_object(dep) {
            Ok(())
        } else {
            Err(VcsError::InvalidBundle(format!(
                "{context} references missing object {}",
                dep.to_hex()
            )))
        }
    };

    for (ref_name, target_oid) in planned_refs {
        ensure_present(*target_oid, &format!("ref {}", ref_name.as_bstr()))?;
    }

    let object_hash = repo.object_hash();
    for obj in parsed_objects {
        let hex = obj.oid.to_hex();
        match obj.kind {
            Kind::Commit => {
                let commit =
                    gix::objs::CommitRef::from_bytes(obj.data, object_hash).map_err(|e| {
                        VcsError::InvalidBundle(format!("invalid commit object {hex}: {e}"))
                    })?;
                ensure_present(commit.tree(), &format!("commit {hex} tree"))?;
                for parent in commit.parents() {
                    ensure_present(parent, &format!("commit {hex} parent"))?;
                }
            }
            Kind::Tree => {
                let tree = gix::objs::TreeRef::from_bytes(obj.data, object_hash).map_err(|e| {
                    VcsError::InvalidBundle(format!("invalid tree object {hex}: {e}"))
                })?;
                for entry in tree.entries {
                    if entry.mode.kind() == EntryKind::Commit {
                        continue;
                    }
                    ensure_present(entry.oid.to_owned(), &format!("tree {hex} entry"))?;
                }
            }
            Kind::Tag => {
                let tag = gix::objs::TagRef::from_bytes(obj.data, object_hash).map_err(|e| {
                    VcsError::InvalidBundle(format!("invalid tag object {hex}: {e}"))
                })?;
                ensure_present(tag.target(), &format!("tag {hex} target"))?;
            }
            Kind::Blob => {}
        }
    }

    Ok(())
}

pub(crate) fn ensure_no_symlink_components(
    workdir: &Path,
    rel_path: &Path,
) -> Result<(), VcsError> {
    let mut current = workdir.to_path_buf();
    for component in rel_path.components() {
        current.push(component);
        match std::fs::symlink_metadata(&current) {
            Ok(meta) => {
                if is_symlink_or_reparse_point(&meta) {
                    return Err(VcsError::InvalidPath(format!(
                        "refusing to traverse symlink or reparse point during checkout: {}",
                        rel_path.display()
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => return Err(VcsError::Io(err)),
        }
    }
    Ok(())
}

pub(crate) fn is_symlink_or_reparse_point(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return true;
        }
    }
    false
}

pub(crate) fn is_internal_repo_entry(name: &str) -> bool {
    let trimmed = name.trim_end_matches(['.', ' ']);
    trimmed.eq_ignore_ascii_case(".git")
        || trimmed.eq_ignore_ascii_case(".netground")
        || is_git_short_name_alias(trimmed)
        || is_netground_short_name_alias(trimmed)
}

pub(crate) fn validate_entry_name(name: &str) -> Result<(), VcsError> {
    let trimmed = name.trim_end_matches(['.', ' ']);
    if trimmed != name
        || trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || is_internal_repo_entry(trimmed)
        || is_windows_reserved_name(trimmed)
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains(':')
    {
        return Err(VcsError::InvalidPath(format!(
            "unsafe path component in tree: {name:?}"
        )));
    }
    Ok(())
}

fn is_short_name_alias(name: &str, prefix: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let lower = stem.to_ascii_lowercase();
    match lower.strip_prefix(prefix) {
        Some(rest) => !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()),
        None => false,
    }
}

fn is_git_short_name_alias(name: &str) -> bool {
    is_short_name_alias(name, "git~")
}

fn is_netground_short_name_alias(name: &str) -> bool {
    is_short_name_alias(name, "netgro~")
}

fn is_windows_reserved_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let upper = base.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

fn encode_kind(kind: Kind) -> u8 {
    match kind {
        Kind::Commit => 1,
        Kind::Tree => 2,
        Kind::Blob => 3,
        Kind::Tag => 4,
    }
}

fn decode_kind(byte: u8) -> Result<Kind, VcsError> {
    match byte {
        1 => Ok(Kind::Commit),
        2 => Ok(Kind::Tree),
        3 => Ok(Kind::Blob),
        4 => Ok(Kind::Tag),
        other => Err(VcsError::InvalidBundle(format!(
            "unknown object kind byte: {other}"
        ))),
    }
}

fn ref_name_utf8(bytes: &[u8]) -> Result<String, VcsError> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| VcsError::InvalidRefName("non-UTF-8 reference name".into()))
}
