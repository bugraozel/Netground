//! Pure-Rust file tree listing, bounded file reader, commit history walker, and short-hash lookup.

use std::collections::{BinaryHeap, HashSet};
use std::io::{ErrorKind, Read};
use std::path::Path;

use gix::objs::tree::EntryKind;
use gix::ObjectId;
use serde::{Deserialize, Serialize};

use crate::git_bridge::{ensure_no_symlink_components, is_symlink_or_reparse_point};
use crate::worktree::{
    load_commit_tree_snapshot, read_head_state, rel_string_to_path, require_workdir,
    resolve_rev_to_tree_snapshot, scan_worktree_files, validate_and_normalize_rel_path,
};
use crate::VcsError;

/// Maximum UTF-8 byte length returned by [`read_file_content`] (2 MiB).
pub const MAX_PREVIEW_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_COMMIT_PREVIEW_LOAD_BYTES: u64 = 16 * 1024 * 1024;
const MAX_COMMIT_HISTORY_LIMIT: usize = 500;
const MIN_SHORT_HASH_LEN: usize = 4;
const MAX_SHORT_HASH_LEN: usize = 40;
const SHORT_OID_LEN: usize = 8;

/// Metadata for a single file entry returned by [`list_tree_files`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreeFileEntry {
    pub path: String,
    pub size_bytes: u64,
    pub is_executable: bool,
}

/// Bounded file preview payload returned by [`read_file_content`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileContentView {
    pub path: String,
    pub content: Option<String>,
    pub is_binary: bool,
    pub truncated: bool,
    pub size_bytes: u64,
    pub line_count: usize,
}

/// Commit metadata returned by [`list_commit_history`] and [`resolve_short_commit_hash`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitSummary {
    pub oid: String,
    pub short_oid: String,
    pub author_name: String,
    pub author_email: String,
    pub timestamp_unix: i64,
    pub message_summary: String,
    pub message_body: String,
    pub parents: Vec<String>,
}

/// Resolution result for [`resolve_short_commit_hash`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShortHashResolution {
    Unique(CommitSummary),
    Ambiguous(Vec<String>),
    NotFound,
}

/// List regular files in `repo_path`'s working tree (`rev == None`) or in commit `rev`'s tree.
///
/// Entries are sorted lexicographically by POSIX relative path (`/`). Internal `.git`/`.netground`
/// paths, Windows 8.3 aliases, symlinks/reparse points, and submodule gitlinks are excluded.
pub fn list_tree_files(
    repo_path: &Path,
    rev: Option<&str>,
) -> Result<Vec<TreeFileEntry>, VcsError> {
    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;

    match rev {
        Some(rev_str) => {
            let snapshot = resolve_rev_to_tree_snapshot(&repo, rev_str)?;
            let mut entries = Vec::with_capacity(snapshot.files.len());
            for (path, (kind, oid)) in snapshot.files {
                let header = repo
                    .find_header(oid)
                    .map_err(|e| VcsError::Git(e.to_string()))?;
                entries.push(TreeFileEntry {
                    path,
                    size_bytes: header.size(),
                    is_executable: kind == EntryKind::BlobExecutable,
                });
            }
            Ok(entries)
        }
        None => {
            let workdir = require_workdir(&repo)?.to_owned();
            let head = read_head_state(&repo)?;
            let gitlinks = match head.commit_oid {
                Some(oid) => load_commit_tree_snapshot(&repo, oid)?.gitlinks,
                None => Default::default(),
            };
            let wt_files = scan_worktree_files(&workdir, &gitlinks, false)?;
            let mut entries = Vec::with_capacity(wt_files.len());
            for (path, abs_path) in wt_files {
                let meta = match std::fs::symlink_metadata(&abs_path) {
                    Ok(m) => m,
                    Err(err) if err.kind() == ErrorKind::NotFound => continue,
                    Err(err) => return Err(VcsError::Io(err)),
                };
                if is_symlink_or_reparse_point(&meta) || !meta.is_file() {
                    continue;
                }
                entries.push(TreeFileEntry {
                    path,
                    size_bytes: meta.len(),
                    is_executable: is_file_executable(&meta),
                });
            }
            Ok(entries)
        }
    }
}

/// Read a strictly validated, size-bounded file preview from the working tree (`rev == None`) or
/// from revision `rev`.
///
/// Rejects path traversal (`..`), `.git`, `.netground`, Windows reserved/alias names,
/// symlinks/reparse points, and non-regular files. Reads at most [`MAX_PREVIEW_FILE_BYTES`] + 1
/// bytes from disk, detects NUL/non-UTF-8 content as binary, and cleanly trims a split multi-byte
/// UTF-8 sequence at the 2 MiB truncation boundary.
pub fn read_file_content(
    repo_path: &Path,
    rel_path: &str,
    rev: Option<&str>,
) -> Result<FileContentView, VcsError> {
    let normalized = validate_and_normalize_rel_path(rel_path)?;
    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;

    match rev {
        Some(rev_str) => {
            let snapshot = resolve_rev_to_tree_snapshot(&repo, rev_str)?;
            let Some(&(_kind, oid)) = snapshot.files.get(&normalized) else {
                return Err(VcsError::InvalidPath(format!(
                    "path does not exist in tree: {normalized}"
                )));
            };
            let header = repo
                .find_header(oid)
                .map_err(|e| VcsError::Git(e.to_string()))?;
            let size_bytes = header.size();
            if size_bytes > MAX_COMMIT_PREVIEW_LOAD_BYTES {
                return Ok(FileContentView {
                    path: normalized,
                    content: None,
                    is_binary: false,
                    truncated: true,
                    size_bytes,
                    line_count: 0,
                });
            }
            let blob = repo
                .find_blob(oid)
                .map_err(|e| VcsError::Git(e.to_string()))?;
            Ok(build_file_content_view(normalized, &blob.data, size_bytes))
        }
        None => {
            let workdir = require_workdir(&repo)?.to_owned();
            let rel_buf = rel_string_to_path(&normalized);
            ensure_no_symlink_components(&workdir, &rel_buf)?;
            let abs_path = workdir.join(&rel_buf);
            let meta = match std::fs::symlink_metadata(&abs_path) {
                Ok(m) => m,
                Err(err) if err.kind() == ErrorKind::NotFound => {
                    return Err(VcsError::InvalidPath(format!(
                        "path does not exist: {normalized}"
                    )));
                }
                Err(err) => return Err(VcsError::Io(err)),
            };
            if is_symlink_or_reparse_point(&meta) {
                return Err(VcsError::InvalidPath(format!(
                    "refusing to read symlink or reparse point: {normalized}"
                )));
            }
            if !meta.is_file() {
                return Err(VcsError::InvalidPath(format!(
                    "path is not a regular file: {normalized}"
                )));
            }
            let size_bytes = meta.len();
            let file = std::fs::File::open(&abs_path)?;
            let cap = (MAX_PREVIEW_FILE_BYTES as u64).saturating_add(1);
            let mut buf = Vec::new();
            file.take(cap).read_to_end(&mut buf)?;
            Ok(build_file_content_view(normalized, &buf, size_bytes))
        }
    }
}

/// Walk commits reachable from `rev` (or `HEAD` when `None`) in reverse-chronological order,
/// returning at most `limit.min(500)` summaries (or an empty list for `limit == 0` or an unborn
/// repository).
pub fn list_commit_history(
    repo_path: &Path,
    rev: Option<&str>,
    limit: usize,
) -> Result<Vec<CommitSummary>, VcsError> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let cap = limit.min(MAX_COMMIT_HISTORY_LIMIT);
    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;

    let start_oid = match rev {
        Some(rev_str) => {
            if rev_str.is_empty() || rev_str.contains('\0') {
                return Err(VcsError::Git(format!("invalid revision: {rev_str:?}")));
            }
            let id = repo
                .rev_parse_single(rev_str)
                .map_err(|e| VcsError::Git(format!("cannot resolve revision {rev_str:?}: {e}")))?;
            let object = id.object().map_err(|e| VcsError::Git(e.to_string()))?;
            object
                .peel_to_commit()
                .map_err(|e| VcsError::Git(format!("revision {rev_str:?} is not a commit: {e}")))?
                .id
        }
        None => match read_head_state(&repo)?.commit_oid {
            Some(oid) => oid,
            None => return Ok(Vec::new()),
        },
    };

    let mut visited = HashSet::new();
    let mut heap = BinaryHeap::new();
    let (start_summary, start_order_time, start_parents) = read_commit_details(&repo, start_oid)?;
    visited.insert(start_oid);
    heap.push(HeapEntry {
        order_time: start_order_time,
        oid: start_oid,
        summary: start_summary,
        parents: start_parents,
    });

    let mut out = Vec::with_capacity(cap.min(64));
    while let Some(entry) = heap.pop() {
        out.push(entry.summary);
        if out.len() >= cap {
            break;
        }
        for parent_oid in entry.parents {
            if visited.insert(parent_oid) {
                let (summary, order_time, parents) = read_commit_details(&repo, parent_oid)?;
                heap.push(HeapEntry {
                    order_time,
                    oid: parent_oid,
                    summary,
                    parents,
                });
            }
        }
    }

    Ok(out)
}

/// Resolve a 4..=40 ASCII hex commit hash prefix across all commits reachable from `HEAD`,
/// `refs/heads/*`, `refs/tags/*`, and `refs/remotes/netground/*`.
pub fn resolve_short_commit_hash(
    repo_path: &Path,
    prefix: &str,
) -> Result<ShortHashResolution, VcsError> {
    if prefix.len() < MIN_SHORT_HASH_LEN
        || prefix.len() > MAX_SHORT_HASH_LEN
        || !prefix.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(VcsError::InvalidBundle("invalid commit hash prefix".into()));
    }
    let needle = prefix.to_ascii_lowercase();

    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;
    let mut stack = collect_reachable_ref_commits(&repo)?;
    let mut visited = HashSet::new();
    let mut matches: Vec<(ObjectId, String)> = Vec::new();

    while let Some(oid) = stack.pop() {
        if !visited.insert(oid) {
            continue;
        }
        let oid_hex = oid.to_hex().to_string();
        if oid_hex.starts_with(&needle) {
            matches.push((oid, oid_hex));
        }
        let commit = repo
            .find_commit(oid)
            .map_err(|e| VcsError::Git(e.to_string()))?;
        let decoded = commit.decode().map_err(|e| VcsError::Git(e.to_string()))?;
        for parent in decoded.parents() {
            if !visited.contains(&parent) {
                stack.push(parent);
            }
        }
    }

    match matches.len() {
        0 => Ok(ShortHashResolution::NotFound),
        1 => {
            let (oid, _) = matches.pop().expect("single match");
            let (summary, _, _) = read_commit_details(&repo, oid)?;
            Ok(ShortHashResolution::Unique(summary))
        }
        _ => {
            let mut oids: Vec<String> = matches.into_iter().map(|(_, hex)| hex).collect();
            oids.sort();
            Ok(ShortHashResolution::Ambiguous(oids))
        }
    }
}

struct HeapEntry {
    order_time: i64,
    oid: ObjectId,
    summary: CommitSummary,
    parents: Vec<ObjectId>,
}

impl PartialEq for HeapEntry {
    fn eq(&self, other: &Self) -> bool {
        self.order_time == other.order_time && self.oid == other.oid
    }
}

impl Eq for HeapEntry {}

impl PartialOrd for HeapEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for HeapEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.order_time
            .cmp(&other.order_time)
            .then_with(|| self.oid.as_bytes().cmp(other.oid.as_bytes()))
    }
}

fn read_commit_details(
    repo: &gix::Repository,
    oid: ObjectId,
) -> Result<(CommitSummary, i64, Vec<ObjectId>), VcsError> {
    let commit = repo
        .find_commit(oid)
        .map_err(|e| VcsError::Git(e.to_string()))?;
    let decoded = commit.decode().map_err(|e| VcsError::Git(e.to_string()))?;
    let author = decoded.author().map_err(|e| VcsError::Git(e.to_string()))?;
    let committer = decoded
        .committer()
        .map_err(|e| VcsError::Git(e.to_string()))?;
    let author_time = author.time().map(|t| t.seconds).unwrap_or(0);
    let committer_time = committer.time().map(|t| t.seconds).unwrap_or(author_time);

    let (message_summary, message_body) = split_commit_message(decoded.message.as_ref());
    let oid_hex = oid.to_hex().to_string();
    let short_oid = oid_hex.chars().take(SHORT_OID_LEN).collect();
    let parent_oids: Vec<ObjectId> = decoded.parents().collect();
    let parents = parent_oids.iter().map(|p| p.to_hex().to_string()).collect();

    Ok((
        CommitSummary {
            oid: oid_hex,
            short_oid,
            author_name: String::from_utf8_lossy(author.name.as_ref()).into_owned(),
            author_email: String::from_utf8_lossy(author.email.as_ref()).into_owned(),
            timestamp_unix: author_time,
            message_summary,
            message_body,
            parents,
        },
        committer_time,
        parent_oids,
    ))
}

fn split_commit_message(raw_msg: &[u8]) -> (String, String) {
    let full = String::from_utf8_lossy(raw_msg);
    let normalized = full.trim_end_matches(['\r', '\n']);
    match normalized.split_once('\n') {
        Some((first, rest)) => (
            first.trim_end_matches('\r').to_owned(),
            rest.trim().to_owned(),
        ),
        None => (normalized.to_owned(), String::new()),
    }
}

fn collect_reachable_ref_commits(repo: &gix::Repository) -> Result<Vec<ObjectId>, VcsError> {
    let mut tips = Vec::new();
    if let Some(head_oid) = read_head_state(repo)?.commit_oid {
        tips.push(head_oid);
    }

    let references = repo
        .references()
        .map_err(|e| VcsError::Git(e.to_string()))?;

    for item in references
        .local_branches()
        .map_err(|e| VcsError::Git(e.to_string()))?
    {
        let mut r = item.map_err(|e| VcsError::Git(e.to_string()))?;
        if let Ok(commit) = r.peel_to_commit() {
            tips.push(commit.id);
        }
    }

    for item in references
        .tags()
        .map_err(|e| VcsError::Git(e.to_string()))?
    {
        let mut r = item.map_err(|e| VcsError::Git(e.to_string()))?;
        if let Ok(commit) = r.peel_to_commit() {
            tips.push(commit.id);
        }
    }

    for item in references
        .prefixed("refs/remotes/netground/")
        .map_err(|e| VcsError::Git(e.to_string()))?
    {
        let mut r = item.map_err(|e| VcsError::Git(e.to_string()))?;
        if let Ok(commit) = r.peel_to_commit() {
            tips.push(commit.id);
        }
    }

    Ok(tips)
}

fn build_file_content_view(path: String, bytes: &[u8], size_bytes: u64) -> FileContentView {
    let truncated =
        size_bytes > MAX_PREVIEW_FILE_BYTES as u64 || bytes.len() > MAX_PREVIEW_FILE_BYTES;
    let effective_size = size_bytes.max(bytes.len() as u64);
    let prefix = if bytes.len() > MAX_PREVIEW_FILE_BYTES {
        &bytes[..MAX_PREVIEW_FILE_BYTES]
    } else {
        bytes
    };

    if prefix.contains(&0) {
        return FileContentView {
            path,
            content: None,
            is_binary: true,
            truncated,
            size_bytes: effective_size,
            line_count: 0,
        };
    }

    let valid_text = match std::str::from_utf8(prefix) {
        Ok(text) => Some(text),
        Err(err) if truncated && err.error_len().is_none() => {
            std::str::from_utf8(&prefix[..err.valid_up_to()]).ok()
        }
        Err(_) => None,
    };

    match valid_text {
        Some(text) => FileContentView {
            path,
            content: Some(text.to_owned()),
            is_binary: false,
            truncated,
            size_bytes: effective_size,
            line_count: text.lines().count(),
        },
        None => FileContentView {
            path,
            content: None,
            is_binary: true,
            truncated,
            size_bytes: effective_size,
            line_count: 0,
        },
    }
}

fn is_file_executable(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}
