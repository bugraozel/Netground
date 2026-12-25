//! Pure-Rust worktree status inspection, bounded unified diff, and safe commit builder.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use gix::objs::tree::{Entry, EntryKind};
use gix::objs::{Kind, Tree};
use gix::prelude::ReferenceExt as _;
use gix::ObjectId;
use serde::{Deserialize, Serialize};

use crate::git_bridge::{
    collect_tree_entries, ensure_no_symlink_components, is_internal_repo_entry,
    is_symlink_or_reparse_point, validate_entry_name, MAX_TREE_DEPTH, MAX_TREE_ENTRIES,
};
use crate::VcsError;

/// Maximum UTF-8 byte length emitted by [`compute_repo_diff`] (512 KiB).
pub const MAX_DIFF_OUTPUT_BYTES: usize = 512 * 1024;

/// Suffix appended by [`compute_repo_diff`] when output exceeds [`MAX_DIFF_OUTPUT_BYTES`].
pub const DIFF_TRUNCATION_MARKER: &str = "\n... [diff truncated at 512 KiB]\n";
const MAX_WORKTREE_FILE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_COMMIT_FILE_BYTES: u64 = 64 * 1024 * 1024;
const CONTEXT_LINES: usize = 3;
const MAX_LCS_CELLS: usize = 250_000;

/// Summary of the working tree state relative to `HEAD`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoWorktreeStatus {
    pub head_branch: Option<String>,
    pub head_oid: Option<String>,
    pub modified: Vec<String>,
    pub added: Vec<String>,
    pub deleted: Vec<String>,
    pub untracked: Vec<String>,
}

/// Inspect `repo_path`'s `HEAD` branch/commit and classify working-tree changes relative to `HEAD`.
///
/// `.git`, `.netground` (including case and Windows 8.3 aliases), and symlinks/reparse points are
/// always skipped without following them.
pub fn inspect_repo_status(repo_path: &Path) -> Result<RepoWorktreeStatus, VcsError> {
    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;
    let workdir = require_workdir(&repo)?.to_owned();
    let head = read_head_state(&repo)?;
    let head_snapshot = match head.commit_oid {
        Some(oid) => load_commit_tree_snapshot(&repo, oid)?,
        None => TreeSnapshot::default(),
    };

    let mut wt_files = scan_worktree_files(&workdir, &head_snapshot.gitlinks, false)?;
    let mut modified = Vec::new();
    let mut deleted = Vec::new();

    let object_hash = repo.object_hash();
    for (rel, (head_kind, head_oid)) in &head_snapshot.files {
        if let Some(abs_path) = wt_files.remove(rel) {
            if is_worktree_file_modified(&repo, object_hash, &abs_path, *head_kind, *head_oid)? {
                modified.push(rel.clone());
            }
        } else {
            deleted.push(rel.clone());
        }
    }

    let untracked: Vec<String> = wt_files.into_keys().collect();

    Ok(RepoWorktreeStatus {
        head_branch: head.branch,
        head_oid: head.commit_oid.map(|oid| oid.to_hex().to_string()),
        modified,
        added: Vec::new(),
        deleted,
        untracked,
    })
}

/// Compute a bounded unified diff for `repo_path`.
///
/// - When `base_rev` is `None`, the base side is `HEAD` (or an empty tree on an unborn repo).
/// - When `target_rev` is `None`, the target side is the current working tree (excluding `.git`,
///   `.netground`, aliases, and symlinks/reparse points).
/// - Files containing NUL bytes or invalid UTF-8 emit `Binary files a/<path> and b/<path> differ\n`.
/// - Output is capped at [`MAX_DIFF_OUTPUT_BYTES`] with an explicit truncation suffix.
pub fn compute_repo_diff(
    repo_path: &Path,
    base_rev: Option<&str>,
    target_rev: Option<&str>,
) -> Result<String, VcsError> {
    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;

    let base_snapshot = match base_rev {
        Some(rev) => resolve_rev_to_tree_snapshot(&repo, rev)?,
        None => {
            let head = read_head_state(&repo)?;
            match head.commit_oid {
                Some(oid) => load_commit_tree_snapshot(&repo, oid)?,
                None => TreeSnapshot::default(),
            }
        }
    };

    let (target_snapshot, target_wt) = match target_rev {
        Some(rev) => (Some(resolve_rev_to_tree_snapshot(&repo, rev)?), None),
        None => {
            let workdir = require_workdir(&repo)?.to_owned();
            (
                None,
                Some(scan_worktree_files(
                    &workdir,
                    &base_snapshot.gitlinks,
                    false,
                )?),
            )
        }
    };

    diff_snapshots(
        &repo,
        &base_snapshot,
        target_snapshot.as_ref(),
        target_wt.as_ref(),
    )
}

/// Compute a bounded unified diff for a single commit relative to its first parent,
/// or relative to the empty tree when `commit_oid` is a root commit (0 parents).
///
/// Uses the same binary detection, oversized-file notice, and [`MAX_DIFF_OUTPUT_BYTES`] truncation
/// rules as [`compute_repo_diff`].
pub fn compute_commit_diff(repo_path: &Path, commit_oid: &str) -> Result<String, VcsError> {
    if commit_oid.is_empty() || commit_oid.contains('\0') {
        return Err(VcsError::Git(format!(
            "invalid commit revision: {commit_oid:?}"
        )));
    }
    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;
    let id = repo
        .rev_parse_single(commit_oid)
        .map_err(|e| VcsError::Git(format!("cannot resolve commit {commit_oid:?}: {e}")))?;
    let commit = id
        .object()
        .map_err(|e| VcsError::Git(e.to_string()))?
        .peel_to_commit()
        .map_err(|e| VcsError::Git(format!("revision {commit_oid:?} is not a commit: {e}")))?;
    let target_tree = commit.tree().map_err(|e| VcsError::Git(e.to_string()))?;
    let target_snapshot = tree_to_snapshot(&repo, target_tree)?;
    let first_parent_oid = commit
        .decode()
        .map_err(|e| VcsError::Git(e.to_string()))?
        .parents()
        .next();
    let base_snapshot = match first_parent_oid {
        Some(parent_oid) => load_commit_tree_snapshot(&repo, parent_oid)?,
        None => TreeSnapshot::default(),
    };

    diff_snapshots(&repo, &base_snapshot, Some(&target_snapshot), None)
}

fn diff_snapshots(
    repo: &gix::Repository,
    base_snapshot: &TreeSnapshot,
    target_snapshot: Option<&TreeSnapshot>,
    target_wt: Option<&BTreeMap<String, PathBuf>>,
) -> Result<String, VcsError> {
    let object_hash = repo.object_hash();
    let mut all_paths = BTreeSet::new();
    for key in base_snapshot.files.keys() {
        all_paths.insert(key.as_str());
    }
    if let Some(snapshot) = target_snapshot {
        for key in snapshot.files.keys() {
            all_paths.insert(key.as_str());
        }
    } else if let Some(wt) = target_wt {
        for key in wt.keys() {
            all_paths.insert(key.as_str());
        }
    }

    let mut writer = DiffWriter::new();
    for rel in all_paths {
        let base_entry = base_snapshot.files.get(rel).copied();

        if let Some(snapshot) = target_snapshot {
            let tgt_entry = snapshot.files.get(rel).copied();
            if base_entry.map(|(_, oid)| oid) == tgt_entry.map(|(_, oid)| oid) {
                continue;
            }
            let old_side = load_tree_blob_bounded(repo, base_entry.map(|(_, oid)| oid))?;
            let new_side = load_tree_blob_bounded(repo, tgt_entry.map(|(_, oid)| oid))?;
            if !emit_file_diff(&mut writer, rel, old_side, new_side) {
                break;
            }
        } else if let Some(wt) = target_wt {
            let wt_path = wt.get(rel);
            if base_entry.is_none() && wt_path.is_none() {
                continue;
            }
            if let (Some((base_kind, base_oid)), Some(path)) = (base_entry, wt_path) {
                if !is_worktree_file_modified(repo, object_hash, path, base_kind, base_oid)? {
                    continue;
                }
            }
            let old_side = load_tree_blob_bounded(repo, base_entry.map(|(_, oid)| oid))?;
            let new_side = match wt_path {
                Some(path) => load_worktree_file_bounded(path, MAX_WORKTREE_FILE_BYTES)?,
                None => FileData::Missing,
            };
            if let (FileData::Bytes(ref a), FileData::Bytes(ref b)) = (&old_side, &new_side) {
                if a == b {
                    continue;
                }
            }
            if !emit_file_diff(&mut writer, rel, old_side, new_side) {
                break;
            }
        }
    }

    Ok(writer.finish())
}

/// Snapshot working-tree files into a new canonical Git commit and advance the current branch ref.
///
/// - When `paths` is `None`, walks the entire working tree skipping `.git` and `.netground`
///   (and their case / Windows 8.3 aliases) and rejecting symlinks, reparse points, and invalid
///   file names with [`VcsError::InvalidPath`].
/// - When `paths` is `Some(list)`, validates every component with `validate_entry_name` and
///   `ensure_no_symlink_components` and updates/adds/deletes only those paths relative to `HEAD`.
/// - Returns `(new_commit_oid_hex, changed_files_count)`. Returns `Err(VcsError::Git("nothing to
///   commit"))` when no files changed relative to `HEAD`.
pub fn create_worktree_commit(
    repo_path: &Path,
    message: &str,
    author_name: &str,
    author_email: &str,
    paths: Option<&[String]>,
) -> Result<(String, u32), VcsError> {
    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;
    let workdir = require_workdir(&repo)?.to_owned();
    let head = read_head_state(&repo)?;
    let head_snapshot = match head.commit_oid {
        Some(oid) => load_commit_tree_snapshot(&repo, oid)?,
        None => TreeSnapshot::default(),
    };
    let object_hash = repo.object_hash();

    let target_files = match paths {
        None => {
            let wt_files = scan_worktree_files(&workdir, &head_snapshot.gitlinks, true)?;
            let mut next = BTreeMap::new();
            for (rel, abs_path) in wt_files {
                let rel_buf = rel_string_to_path(&rel);
                ensure_no_symlink_components(&workdir, &rel_buf)?;
                let (kind, oid) = stage_worktree_file(
                    &repo,
                    object_hash,
                    &abs_path,
                    head_snapshot.files.get(&rel),
                )?;
                next.insert(rel, (kind, oid));
            }
            next
        }
        Some(raw_paths) => {
            let head_lower: BTreeMap<String, &str> = head_snapshot
                .files
                .keys()
                .map(|k| (k.to_ascii_lowercase(), k.as_str()))
                .collect();
            let mut normalized = BTreeSet::new();
            let mut normalized_lower: BTreeMap<String, String> = BTreeMap::new();
            for raw in raw_paths {
                let rel = validate_and_normalize_rel_path(raw)?;
                if is_under_gitlink(&rel, &head_snapshot.gitlinks) {
                    return Err(VcsError::InvalidPath(format!(
                        "cannot modify submodule path: {rel}"
                    )));
                }
                let rel_lower = rel.to_ascii_lowercase();
                if !head_snapshot.files.contains_key(&rel) {
                    if let Some(existing) = head_lower.get(&rel_lower) {
                        return Err(VcsError::InvalidPath(format!(
                            "path collides case-insensitively with tracked path: {rel} vs {existing}"
                        )));
                    }
                }
                if let Some(other) = normalized_lower.get(&rel_lower) {
                    if other != &rel {
                        return Err(VcsError::InvalidPath(format!(
                            "path collides case-insensitively with another requested path: {rel} vs {other}"
                        )));
                    }
                } else {
                    normalized_lower.insert(rel_lower, rel.clone());
                }
                normalized.insert(rel);
            }
            let mut next = head_snapshot.files.clone();
            for rel in normalized {
                let rel_buf = rel_string_to_path(&rel);
                ensure_no_symlink_components(&workdir, &rel_buf)?;
                let abs_path = workdir.join(&rel_buf);
                match std::fs::symlink_metadata(&abs_path) {
                    Ok(meta) => {
                        if is_symlink_or_reparse_point(&meta) {
                            return Err(VcsError::InvalidPath(format!(
                                "refusing to commit symlink or reparse point: {rel}"
                            )));
                        }
                        if !meta.is_file() {
                            return Err(VcsError::InvalidPath(format!(
                                "path is not a regular file: {rel}"
                            )));
                        }
                        let (kind, oid) = stage_worktree_file(
                            &repo,
                            object_hash,
                            &abs_path,
                            head_snapshot.files.get(&rel),
                        )?;
                        next.insert(rel, (kind, oid));
                    }
                    Err(err) if err.kind() == ErrorKind::NotFound => {
                        if head_snapshot.files.contains_key(&rel) {
                            next.remove(&rel);
                        } else {
                            return Err(VcsError::InvalidPath(format!(
                                "path does not exist: {rel}"
                            )));
                        }
                    }
                    Err(err) => return Err(VcsError::Io(err)),
                }
            }
            next
        }
    };

    let changed_count = count_changed_entries(&head_snapshot.files, &target_files)?;
    if changed_count == 0 {
        return Err(VcsError::Git("nothing to commit".into()));
    }

    let tree_id = write_tree_recursive(&repo, &target_files, &head_snapshot.gitlinks)?;

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0);
    let sig = gix::actor::Signature {
        name: author_name.into(),
        email: author_email.into(),
        time: gix::date::Time {
            seconds: now_secs,
            offset: 0,
        },
    };
    let mut time_buf = Default::default();
    let sig_ref = sig.to_ref(&mut time_buf);
    let parents: Vec<ObjectId> = head.commit_oid.into_iter().collect();
    let commit_id = repo
        .commit_as(
            sig_ref,
            sig_ref,
            head.target_ref.as_str(),
            message,
            tree_id,
            parents,
        )
        .map_err(|e| VcsError::Git(e.to_string()))?
        .detach();

    Ok((commit_id.to_hex().to_string(), changed_count))
}

/// Return the symbolic local branch ref targeted by `HEAD` (e.g. `Some("refs/heads/main")`)
/// without requiring a working tree or scanning/hashing worktree files.
///
/// Returns `Ok(None)` when `HEAD` is detached, unborn, or points outside `refs/heads/`.
pub fn read_head_branch_ref(repo_path: &Path) -> Result<Option<String>, VcsError> {
    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;
    let head = repo.head().map_err(|e| VcsError::Git(e.to_string()))?;
    match head.detach_repo() {
        gix::HeadOwned::Symbolic(reference) => {
            let reference = reference.attach(&repo);
            let target_ref = std::str::from_utf8(reference.name().as_bstr().as_ref())
                .map_err(|_| VcsError::InvalidRefName("non-UTF-8 HEAD target".into()))?;
            Ok(target_ref
                .starts_with("refs/heads/")
                .then(|| target_ref.to_owned()))
        }
        gix::HeadOwned::Unborn(_) | gix::HeadOwned::Detached { .. } => Ok(None),
    }
}

pub(crate) struct HeadState {
    pub(crate) branch: Option<String>,
    pub(crate) commit_oid: Option<ObjectId>,
    pub(crate) target_ref: String,
}

pub(crate) fn require_workdir(repo: &gix::Repository) -> Result<&Path, VcsError> {
    repo.workdir()
        .ok_or_else(|| VcsError::Git("cannot operate on a bare repository".into()))
}

pub(crate) fn read_head_state(repo: &gix::Repository) -> Result<HeadState, VcsError> {
    let head = repo.head().map_err(|e| VcsError::Git(e.to_string()))?;
    match head.detach_repo() {
        gix::HeadOwned::Unborn(full_name) => {
            let target_ref = std::str::from_utf8(full_name.as_bstr().as_ref())
                .map_err(|_| VcsError::InvalidRefName("non-UTF-8 HEAD target".into()))?
                .to_owned();
            let branch = target_ref.strip_prefix("refs/heads/").map(str::to_owned);
            Ok(HeadState {
                branch,
                commit_oid: None,
                target_ref,
            })
        }
        gix::HeadOwned::Symbolic(reference) => {
            let mut reference = reference.attach(repo);
            let target_ref = std::str::from_utf8(reference.name().as_bstr().as_ref())
                .map_err(|_| VcsError::InvalidRefName("non-UTF-8 HEAD target".into()))?
                .to_owned();
            let branch = target_ref.strip_prefix("refs/heads/").map(str::to_owned);
            let commit_oid = reference
                .peel_to_commit()
                .map_err(|e| VcsError::Git(e.to_string()))?
                .id;
            Ok(HeadState {
                branch,
                commit_oid: Some(commit_oid),
                target_ref,
            })
        }
        gix::HeadOwned::Detached { target, .. } => {
            let commit_oid = repo
                .find_commit(target)
                .map_err(|e| VcsError::Git(e.to_string()))?
                .id;
            Ok(HeadState {
                branch: None,
                commit_oid: Some(commit_oid),
                target_ref: "HEAD".to_owned(),
            })
        }
    }
}

#[derive(Default)]
pub(crate) struct TreeSnapshot {
    pub(crate) files: BTreeMap<String, (EntryKind, ObjectId)>,
    pub(crate) gitlinks: BTreeMap<String, ObjectId>,
}

fn is_under_gitlink(rel: &str, gitlinks: &BTreeMap<String, ObjectId>) -> bool {
    gitlinks.keys().any(|g| {
        let mut rel_parts = rel.split('/');
        g.split('/').all(|g_seg| {
            rel_parts
                .next()
                .is_some_and(|r_seg| r_seg.eq_ignore_ascii_case(g_seg))
        })
    })
}

pub(crate) fn resolve_rev_to_tree_snapshot(
    repo: &gix::Repository,
    rev: &str,
) -> Result<TreeSnapshot, VcsError> {
    if rev.is_empty() || rev.contains('\0') {
        return Err(VcsError::Git(format!("invalid revision: {rev:?}")));
    }
    let id = repo
        .rev_parse_single(rev)
        .map_err(|e| VcsError::Git(format!("cannot resolve revision {rev:?}: {e}")))?;
    let object = id.object().map_err(|e| VcsError::Git(e.to_string()))?;
    let tree = object
        .peel_to_tree()
        .map_err(|e| VcsError::Git(format!("revision {rev:?} is not a commit or tree: {e}")))?;
    tree_to_snapshot(repo, tree)
}

pub(crate) fn load_commit_tree_snapshot(
    repo: &gix::Repository,
    commit_oid: ObjectId,
) -> Result<TreeSnapshot, VcsError> {
    let commit = repo
        .find_commit(commit_oid)
        .map_err(|e| VcsError::Git(e.to_string()))?;
    let tree = commit.tree().map_err(|e| VcsError::Git(e.to_string()))?;
    tree_to_snapshot(repo, tree)
}

fn tree_to_snapshot(
    repo: &gix::Repository,
    root_tree: gix::Tree<'_>,
) -> Result<TreeSnapshot, VcsError> {
    let mut raw = Vec::new();
    collect_tree_entries(repo, root_tree, &mut raw, true)?;
    let mut snapshot = TreeSnapshot::default();
    for (rel_buf, kind, oid) in raw {
        let mut parts = Vec::new();
        for comp in rel_buf.components() {
            let s = comp
                .as_os_str()
                .to_str()
                .ok_or_else(|| VcsError::InvalidPath("non-UTF-8 path in tree".into()))?;
            parts.push(s);
        }
        let rel = parts.join("/");
        if kind == EntryKind::Commit {
            snapshot.gitlinks.insert(rel, oid);
        } else {
            snapshot.files.insert(rel, (kind, oid));
        }
    }
    Ok(snapshot)
}

pub(crate) fn scan_worktree_files(
    workdir: &Path,
    skip_gitlinks: &BTreeMap<String, ObjectId>,
    reject_unsafe: bool,
) -> Result<BTreeMap<String, PathBuf>, VcsError> {
    let mut out = BTreeMap::new();
    let mut stack = vec![(workdir.to_path_buf(), String::new(), 0usize)];

    while let Some((dir, prefix, depth)) = stack.pop() {
        let entries = std::fs::read_dir(&dir)?;
        let mut subdirs = Vec::new();
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            let raw_name = entry.file_name();
            let name = match raw_name.to_str() {
                Some(s) => s,
                None => {
                    if reject_unsafe {
                        return Err(VcsError::InvalidPath(
                            "non-UTF-8 filename in working tree".into(),
                        ));
                    }
                    continue;
                }
            };

            if is_internal_repo_entry(name) {
                continue;
            }

            let rel = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };

            let meta = std::fs::symlink_metadata(&path)?;
            if is_symlink_or_reparse_point(&meta) {
                if reject_unsafe {
                    return Err(VcsError::InvalidPath(format!(
                        "refusing to traverse symlink or reparse point: {rel}"
                    )));
                }
                continue;
            }

            if let Err(err) = validate_entry_name(name) {
                if reject_unsafe {
                    return Err(err);
                }
                continue;
            }

            if meta.is_dir() {
                if skip_gitlinks.contains_key(&rel) {
                    continue;
                }
                let next_depth = depth + 1;
                if next_depth > MAX_TREE_DEPTH {
                    return Err(VcsError::InvalidPath(format!(
                        "working tree exceeds maximum nesting depth ({MAX_TREE_DEPTH})"
                    )));
                }
                subdirs.push((path, rel, next_depth));
            } else if meta.is_file() {
                if skip_gitlinks.contains_key(&rel) {
                    if reject_unsafe {
                        return Err(VcsError::InvalidPath(format!(
                            "cannot replace submodule gitlink with file: {rel}"
                        )));
                    }
                    continue;
                }
                if out.len() >= MAX_TREE_ENTRIES {
                    return Err(VcsError::InvalidPath(format!(
                        "working tree exceeds maximum entry count ({MAX_TREE_ENTRIES})"
                    )));
                }
                out.insert(rel, path);
            }
        }
        subdirs.sort_by(|a, b| b.1.cmp(&a.1));
        stack.extend(subdirs);
    }

    Ok(out)
}

pub(crate) fn validate_and_normalize_rel_path(raw: &str) -> Result<String, VcsError> {
    if raw.is_empty() {
        return Err(VcsError::InvalidPath("empty path".into()));
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        validate_entry_name(seg)?;
        parts.push(seg);
        if parts.len() > MAX_TREE_DEPTH {
            return Err(VcsError::InvalidPath(format!(
                "path exceeds maximum nesting depth ({MAX_TREE_DEPTH})"
            )));
        }
    }
    Ok(parts.join("/"))
}

pub(crate) fn rel_string_to_path(rel: &str) -> PathBuf {
    let mut buf = PathBuf::new();
    for seg in rel.split('/') {
        buf.push(seg);
    }
    buf
}

fn is_executable(meta: &std::fs::Metadata, existing: Option<&(EntryKind, ObjectId)>) -> EntryKind {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = existing;
        if (meta.permissions().mode() & 0o111) != 0 {
            EntryKind::BlobExecutable
        } else {
            EntryKind::Blob
        }
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        match existing {
            Some((EntryKind::BlobExecutable, _)) => EntryKind::BlobExecutable,
            _ => EntryKind::Blob,
        }
    }
}

pub(crate) fn is_worktree_file_modified(
    repo: &gix::Repository,
    object_hash: gix::hash::Kind,
    abs_path: &Path,
    head_kind: EntryKind,
    head_oid: ObjectId,
) -> Result<bool, VcsError> {
    let meta = std::fs::symlink_metadata(abs_path)?;
    if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
        return Ok(true);
    }
    #[cfg(unix)]
    if is_executable(&meta, Some(&(head_kind, head_oid))) != head_kind {
        return Ok(true);
    }
    #[cfg(not(unix))]
    let _ = head_kind;

    let header = repo
        .find_header(head_oid)
        .map_err(|e| VcsError::Git(e.to_string()))?;
    if meta.len() != header.size() {
        return Ok(true);
    }
    if meta.len() <= MAX_WORKTREE_FILE_BYTES {
        match load_worktree_file_bounded(abs_path, MAX_WORKTREE_FILE_BYTES)? {
            FileData::Bytes(bytes) => {
                let actual = gix::objs::compute_hash(object_hash, Kind::Blob, &bytes)
                    .map_err(|e| VcsError::Git(e.to_string()))?;
                Ok(actual != head_oid)
            }
            FileData::Oversized | FileData::Missing => Ok(true),
        }
    } else {
        let mut file = std::fs::File::open(abs_path)?;
        let mut hasher = gix::hash::hasher(object_hash);
        let header_bytes = format!("blob {}\0", meta.len());
        hasher.update(header_bytes.as_bytes());
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > meta.len() {
                return Ok(true);
            }
            hasher.update(&buf[..n]);
        }
        if total != meta.len() {
            return Ok(true);
        }
        let actual = hasher
            .try_finalize()
            .map_err(|e| VcsError::Git(e.to_string()))?;
        Ok(actual != head_oid)
    }
}

pub(crate) fn stage_worktree_file(
    repo: &gix::Repository,
    object_hash: gix::hash::Kind,
    abs_path: &Path,
    existing: Option<&(EntryKind, ObjectId)>,
) -> Result<(EntryKind, ObjectId), VcsError> {
    let meta = std::fs::symlink_metadata(abs_path)?;
    if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
        return Err(VcsError::InvalidPath(format!(
            "refusing to commit non-regular file: {}",
            abs_path.display()
        )));
    }
    let bytes = match load_worktree_file_bounded(abs_path, MAX_COMMIT_FILE_BYTES)? {
        FileData::Bytes(b) => b,
        FileData::Oversized => {
            return Err(VcsError::InvalidPath(format!(
                "file exceeds maximum commit size ({MAX_COMMIT_FILE_BYTES} bytes): {}",
                abs_path.display()
            )));
        }
        FileData::Missing => {
            return Err(VcsError::InvalidPath(format!(
                "file disappeared during commit: {}",
                abs_path.display()
            )));
        }
    };
    let kind = is_executable(&meta, existing);
    let computed_oid = gix::objs::compute_hash(object_hash, Kind::Blob, &bytes)
        .map_err(|e| VcsError::Git(e.to_string()))?;
    if let Some((_, existing_oid)) = existing {
        if *existing_oid == computed_oid {
            return Ok((kind, computed_oid));
        }
    }
    let written_oid = repo
        .write_blob(&bytes)
        .map_err(|e| VcsError::Git(e.to_string()))?
        .detach();
    Ok((kind, written_oid))
}

fn count_changed_entries(
    head: &BTreeMap<String, (EntryKind, ObjectId)>,
    next: &BTreeMap<String, (EntryKind, ObjectId)>,
) -> Result<u32, VcsError> {
    let mut keys = BTreeSet::new();
    for k in head.keys() {
        keys.insert(k.as_str());
    }
    for k in next.keys() {
        keys.insert(k.as_str());
    }
    let mut count = 0usize;
    for k in keys {
        if head.get(k) != next.get(k) {
            count += 1;
        }
    }
    u32::try_from(count).map_err(|_| VcsError::Git("too many changed files in commit".into()))
}

enum TreeNode {
    Leaf(EntryKind, ObjectId),
    Dir(BTreeMap<String, TreeNode>),
}

pub(crate) fn write_tree_recursive(
    repo: &gix::Repository,
    files: &BTreeMap<String, (EntryKind, ObjectId)>,
    gitlinks: &BTreeMap<String, ObjectId>,
) -> Result<ObjectId, VcsError> {
    let mut root = BTreeMap::new();
    let entries_iter = files
        .iter()
        .map(|(rel, (kind, oid))| (rel.as_str(), *kind, *oid))
        .chain(
            gitlinks
                .iter()
                .map(|(rel, oid)| (rel.as_str(), EntryKind::Commit, *oid)),
        );
    for (rel, kind, oid) in entries_iter {
        let segments: Vec<&str> = rel.split('/').collect();
        let mut cursor = &mut root;
        for dir_name in &segments[..segments.len() - 1] {
            let entry = cursor
                .entry((*dir_name).to_owned())
                .or_insert_with(|| TreeNode::Dir(BTreeMap::new()));
            match entry {
                TreeNode::Dir(children) => cursor = children,
                TreeNode::Leaf(_, _) => {
                    return Err(VcsError::InvalidPath(format!(
                        "file/directory conflict at {rel}"
                    )));
                }
            }
        }
        let leaf_name = segments[segments.len() - 1];
        cursor.insert(leaf_name.to_owned(), TreeNode::Leaf(kind, oid));
    }
    write_tree_node(repo, root)
}

fn write_tree_node(
    repo: &gix::Repository,
    children: BTreeMap<String, TreeNode>,
) -> Result<ObjectId, VcsError> {
    let mut entries = Vec::with_capacity(children.len());
    for (name, node) in children {
        match node {
            TreeNode::Leaf(kind, oid) => entries.push(Entry {
                mode: kind.into(),
                filename: name.into(),
                oid,
            }),
            TreeNode::Dir(sub_children) => {
                if sub_children.is_empty() {
                    continue;
                }
                let sub_oid = write_tree_node(repo, sub_children)?;
                entries.push(Entry {
                    mode: EntryKind::Tree.into(),
                    filename: name.into(),
                    oid: sub_oid,
                });
            }
        }
    }
    entries.sort_by(cmp_tree_entry);
    let tree = Tree { entries };
    let id = repo
        .write_object(&tree)
        .map_err(|e| VcsError::Git(e.to_string()))?
        .detach();
    Ok(id)
}

fn cmp_tree_entry(a: &Entry, b: &Entry) -> Ordering {
    let a_bytes: &[u8] = a.filename.as_ref();
    let b_bytes: &[u8] = b.filename.as_ref();
    let a_is_tree = a.mode.kind() == EntryKind::Tree;
    let b_is_tree = b.mode.kind() == EntryKind::Tree;
    let min_len = a_bytes.len().min(b_bytes.len());
    match a_bytes[..min_len].cmp(&b_bytes[..min_len]) {
        Ordering::Equal => {
            let a_next =
                a_bytes
                    .get(min_len)
                    .copied()
                    .or(if a_is_tree { Some(b'/') } else { None });
            let b_next =
                b_bytes
                    .get(min_len)
                    .copied()
                    .or(if b_is_tree { Some(b'/') } else { None });
            a_next.cmp(&b_next)
        }
        other => other,
    }
}

enum FileData {
    Missing,
    Oversized,
    Bytes(Vec<u8>),
}

fn load_tree_blob_bounded(
    repo: &gix::Repository,
    oid: Option<ObjectId>,
) -> Result<FileData, VcsError> {
    let Some(oid) = oid else {
        return Ok(FileData::Missing);
    };
    let header = repo
        .find_header(oid)
        .map_err(|e| VcsError::Git(e.to_string()))?;
    if header.size() > MAX_WORKTREE_FILE_BYTES {
        return Ok(FileData::Oversized);
    }
    let blob = repo
        .find_blob(oid)
        .map_err(|e| VcsError::Git(e.to_string()))?;
    Ok(FileData::Bytes(blob.data.clone()))
}

fn load_worktree_file_bounded(path: &Path, max_bytes: u64) -> Result<FileData, VcsError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(FileData::Missing),
        Err(err) => return Err(VcsError::Io(err)),
    };
    if is_symlink_or_reparse_point(&meta) {
        return Err(VcsError::InvalidPath(format!(
            "refusing to read symlink or reparse point: {}",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(VcsError::InvalidPath(format!(
            "path is not a regular file: {}",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Ok(FileData::Oversized);
    }
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    let cap = max_bytes.saturating_add(1);
    file.take(cap).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Ok(FileData::Oversized);
    }
    Ok(FileData::Bytes(buf))
}

fn is_binary(bytes: &[u8]) -> bool {
    bytes.contains(&0) || std::str::from_utf8(bytes).is_err()
}

struct DiffWriter {
    buf: String,
    truncated: bool,
}

impl DiffWriter {
    fn new() -> Self {
        Self {
            buf: String::new(),
            truncated: false,
        }
    }

    fn push_str(&mut self, s: &str) -> bool {
        if self.truncated {
            return false;
        }
        let content_budget = MAX_DIFF_OUTPUT_BYTES - DIFF_TRUNCATION_MARKER.len();
        if self.buf.len().saturating_add(s.len()) <= content_budget {
            self.buf.push_str(s);
            return true;
        }
        let remaining = content_budget.saturating_sub(self.buf.len());
        let mut cut = remaining.min(s.len());
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        self.buf.push_str(&s[..cut]);
        self.buf.push_str(DIFF_TRUNCATION_MARKER);
        self.truncated = true;
        false
    }

    fn finish(self) -> String {
        self.buf
    }
}

fn emit_file_diff(writer: &mut DiffWriter, path: &str, old: FileData, new: FileData) -> bool {
    if matches!(
        (&old, &new),
        (FileData::Oversized, _) | (_, FileData::Oversized)
    ) {
        return writer.push_str(&format!(
            "diff --git a/{path} b/{path}\nFile exceeds 16 MiB diff size limit (a/{path} vs b/{path})\n"
        ));
    }

    let old_bytes = match &old {
        FileData::Bytes(b) => Some(b.as_slice()),
        FileData::Missing => None,
        FileData::Oversized => unreachable!(),
    };
    let new_bytes = match &new {
        FileData::Bytes(b) => Some(b.as_slice()),
        FileData::Missing => None,
        FileData::Oversized => unreachable!(),
    };

    if old_bytes.is_some_and(is_binary) || new_bytes.is_some_and(is_binary) {
        return writer.push_str(&format!(
            "diff --git a/{path} b/{path}\nBinary files a/{path} and b/{path} differ\n"
        ));
    }

    let old_text = old_bytes.map(|b| std::str::from_utf8(b).expect("checked utf8"));
    let new_text = new_bytes.map(|b| std::str::from_utf8(b).expect("checked utf8"));

    if !writer.push_str(&format!("diff --git a/{path} b/{path}\n")) {
        return false;
    }

    match (old_text, new_text) {
        (None, Some(new_s)) => {
            if !writer.push_str(&format!("--- /dev/null\n+++ b/{path}\n")) {
                return false;
            }
            let (lines, trailing_nl) = split_lines_preserving_cr(new_s);
            if lines.is_empty() {
                return true;
            }
            if !writer.push_str(&format!("@@ -0,0 +1,{} @@\n", lines.len())) {
                return false;
            }
            for (idx, line) in lines.iter().enumerate() {
                if !writer.push_str(&format!("+{line}\n")) {
                    return false;
                }
                if !trailing_nl
                    && idx + 1 == lines.len()
                    && !writer.push_str("\\ No newline at end of file\n")
                {
                    return false;
                }
            }
            true
        }
        (Some(old_s), None) => {
            if !writer.push_str(&format!("--- a/{path}\n+++ /dev/null\n")) {
                return false;
            }
            let (lines, trailing_nl) = split_lines_preserving_cr(old_s);
            if lines.is_empty() {
                return true;
            }
            if !writer.push_str(&format!("@@ -1,{} +0,0 @@\n", lines.len())) {
                return false;
            }
            for (idx, line) in lines.iter().enumerate() {
                if !writer.push_str(&format!("-{line}\n")) {
                    return false;
                }
                if !trailing_nl
                    && idx + 1 == lines.len()
                    && !writer.push_str("\\ No newline at end of file\n")
                {
                    return false;
                }
            }
            true
        }
        (Some(old_s), Some(new_s)) => {
            if !writer.push_str(&format!("--- a/{path}\n+++ b/{path}\n")) {
                return false;
            }
            emit_unified_hunks(writer, old_s, new_s)
        }
        (None, None) => true,
    }
}

fn split_lines_preserving_cr(text: &str) -> (Vec<&str>, bool) {
    if text.is_empty() {
        return (Vec::new(), false);
    }
    let has_trailing_newline = text.ends_with('\n');
    let body = if has_trailing_newline {
        &text[..text.len() - 1]
    } else {
        text
    };
    (body.split('\n').collect(), has_trailing_newline)
}

#[derive(Clone, Copy)]
enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

fn emit_unified_hunks(writer: &mut DiffWriter, old_s: &str, new_s: &str) -> bool {
    let (old_lines, old_trailing) = split_lines_preserving_cr(old_s);
    let (new_lines, new_trailing) = split_lines_preserving_cr(new_s);

    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }

    let mut suffix = 0usize;
    while suffix < old_lines.len() - prefix
        && suffix < new_lines.len() - prefix
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mut old_mid = &old_lines[prefix..old_lines.len() - suffix];
    let mut new_mid = &new_lines[prefix..new_lines.len() - suffix];
    let trailing_only_change =
        old_mid.is_empty() && new_mid.is_empty() && old_trailing != new_trailing;

    if trailing_only_change {
        if suffix > 0 {
            suffix -= 1;
        } else {
            prefix = prefix.saturating_sub(1);
        }
        old_mid = &old_lines[prefix..old_lines.len() - suffix];
        new_mid = &new_lines[prefix..new_lines.len() - suffix];
    }

    if old_mid.is_empty() && new_mid.is_empty() {
        return true;
    }

    let mut ops = Vec::with_capacity(old_lines.len() + new_lines.len());
    for line in &old_lines[..prefix] {
        ops.push(DiffOp::Equal(line));
    }

    let m = old_mid.len();
    let n = new_mid.len();
    let cells = m.saturating_mul(n);
    if !trailing_only_change && m > 0 && n > 0 && cells <= MAX_LCS_CELLS {
        let stride = n + 1;
        let mut dp = vec![0u32; (m + 1) * stride];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i * stride + j] = if old_mid[i] == new_mid[j] {
                    dp[(i + 1) * stride + (j + 1)] + 1
                } else {
                    dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
                };
            }
        }
        let mut i = 0usize;
        let mut j = 0usize;
        while i < m && j < n {
            if old_mid[i] == new_mid[j] {
                ops.push(DiffOp::Equal(old_mid[i]));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
                ops.push(DiffOp::Delete(old_mid[i]));
                i += 1;
            } else {
                ops.push(DiffOp::Insert(new_mid[j]));
                j += 1;
            }
        }
        while i < m {
            ops.push(DiffOp::Delete(old_mid[i]));
            i += 1;
        }
        while j < n {
            ops.push(DiffOp::Insert(new_mid[j]));
            j += 1;
        }
    } else {
        for line in old_mid {
            ops.push(DiffOp::Delete(line));
        }
        for line in new_mid {
            ops.push(DiffOp::Insert(line));
        }
    }

    for line in &old_lines[old_lines.len() - suffix..] {
        ops.push(DiffOp::Equal(line));
    }

    // Track 1-based line numbers before each op.
    let mut old_pos = Vec::with_capacity(ops.len() + 1);
    let mut new_pos = Vec::with_capacity(ops.len() + 1);
    let mut cur_old = 1usize;
    let mut cur_new = 1usize;
    for op in &ops {
        old_pos.push(cur_old);
        new_pos.push(cur_new);
        match op {
            DiffOp::Equal(_) => {
                cur_old += 1;
                cur_new += 1;
            }
            DiffOp::Delete(_) => cur_old += 1,
            DiffOp::Insert(_) => cur_new += 1,
        }
    }
    old_pos.push(cur_old);
    new_pos.push(cur_new);

    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, DiffOp::Equal(_))).then_some(idx))
        .collect();

    let mut cluster_start = change_indices[0];
    let mut cluster_end = change_indices[0];
    let mut clusters = Vec::new();
    for &idx in &change_indices[1..] {
        if idx <= cluster_end + 2 * CONTEXT_LINES + 1 {
            cluster_end = idx;
        } else {
            clusters.push((cluster_start, cluster_end));
            cluster_start = idx;
            cluster_end = idx;
        }
    }
    clusters.push((cluster_start, cluster_end));

    for (first, last) in clusters {
        let start = first.saturating_sub(CONTEXT_LINES);
        let end = (last + CONTEXT_LINES + 1).min(ops.len());
        let mut old_count = 0usize;
        let mut new_count = 0usize;
        for op in &ops[start..end] {
            match op {
                DiffOp::Equal(_) => {
                    old_count += 1;
                    new_count += 1;
                }
                DiffOp::Delete(_) => old_count += 1,
                DiffOp::Insert(_) => new_count += 1,
            }
        }
        let old_start = if old_count == 0 {
            old_pos[start].saturating_sub(1)
        } else {
            old_pos[start]
        };
        let new_start = if new_count == 0 {
            new_pos[start].saturating_sub(1)
        } else {
            new_pos[start]
        };
        if !writer.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        )) {
            return false;
        }
        for (offset, op) in ops[start..end].iter().enumerate() {
            let idx = start + offset;
            let (line, missing_nl) = match op {
                DiffOp::Equal(s) => (
                    format!(" {s}\n"),
                    !old_trailing
                        && !new_trailing
                        && old_pos[idx] == old_lines.len()
                        && new_pos[idx] == new_lines.len(),
                ),
                DiffOp::Delete(s) => (
                    format!("-{s}\n"),
                    !old_trailing && old_pos[idx] == old_lines.len(),
                ),
                DiffOp::Insert(s) => (
                    format!("+{s}\n"),
                    !new_trailing && new_pos[idx] == new_lines.len(),
                ),
            };
            if !writer.push_str(&line) {
                return false;
            }
            if missing_nl && !writer.push_str("\\ No newline at end of file\n") {
                return false;
            }
        }
    }

    true
}
