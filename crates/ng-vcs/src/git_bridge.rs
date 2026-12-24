//! Pure-Rust gitoxide bridge for deterministic object bundle export/import, ref updates, and checkout.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use gix::objs::tree::EntryKind;
use gix::objs::Kind;
use gix::prelude::Write as _;
use gix::refs::transaction::{PreviousValue, RefEdit};
use gix::refs::FullName;
use gix::ObjectId;

use crate::VcsError;

const BUNDLE_MAGIC: &[u8; 8] = b"NGOBJ01\0";
const MIN_OBJECT_RECORD_BYTES: usize = 1 + 20 + 1 + 8;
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

    if objects.is_empty() {
        return Ok((Vec::new(), refs_map, HashSet::new()));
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

    Ok((bundle, refs_map, exported_oids))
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
    let repo = open_or_init_repo(repo_path)?;
    let object_hash = repo.object_hash();

    let parsed_objects = parse_and_verify_bundle(bundle_bytes, object_hash)?;
    let planned_refs = validate_and_map_refs(remote_refs, object_hash)?;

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
    }

    Ok(())
}

/// Materialize all files from `ref_name`'s peeled commit tree into `repo_path`'s working tree,
/// rejecting path traversal components, `.git` entries, Windows drive separators, and symlinks.
///
/// Returns the checked-out commit OID as a lowercase hex string.
pub fn checkout_ref_to_worktree(repo_path: &Path, ref_name: &str) -> Result<String, VcsError> {
    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;
    let workdir = repo
        .workdir()
        .ok_or_else(|| VcsError::Git("cannot checkout into a bare repository".into()))?
        .to_owned();

    let mut reference = repo
        .find_reference(ref_name)
        .map_err(|e| VcsError::Git(e.to_string()))?;
    let commit = reference
        .peel_to_commit()
        .map_err(|e| VcsError::Git(e.to_string()))?;
    let commit_hex = commit.id.to_hex().to_string();
    let tree = commit.tree().map_err(|e| VcsError::Git(e.to_string()))?;

    let mut files = Vec::new();
    collect_tree_entries(&repo, tree, &mut files, false)?;

    for (rel_path, _, _) in &files {
        ensure_no_symlink_components(&workdir, rel_path)?;
    }

    for (rel_path, kind, oid) in files {
        ensure_no_symlink_components(&workdir, &rel_path)?;
        let dest = workdir.join(rel_path);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let blob = repo
            .find_blob(oid)
            .map_err(|e| VcsError::Git(e.to_string()))?;
        std::fs::write(&dest, &blob.data)?;
        #[cfg(unix)]
        if kind == EntryKind::BlobExecutable {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&dest)?.permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&dest, perms)?;
        }
        #[cfg(not(unix))]
        let _ = kind;
    }

    Ok(commit_hex)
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

        let target_name = if let Some(branch) = raw_name.strip_prefix("refs/heads/") {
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
