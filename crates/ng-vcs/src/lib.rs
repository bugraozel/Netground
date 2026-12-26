//! Encrypted Git-compatible chunk packing, repo manifests, and gitoxide bridge for Netground.

use ng_crypto::CryptoError;
use thiserror::Error;

pub mod browse;
pub mod chunks;
pub mod git_bridge;
pub mod manifest;
pub mod worktree;

pub use browse::{
    list_commit_history, list_tree_files, read_file_content, resolve_short_commit_hash,
    CommitSummary, FileContentView, ShortHashResolution, TreeFileEntry, MAX_PREVIEW_FILE_BYTES,
};

pub use chunks::{
    decrypt_and_join_pack, split_and_encrypt_pack, EncryptedBlobChunk, MAX_CHUNK_BYTES,
    MAX_PACK_EXPANDED_BYTES,
};
pub use git_bridge::{
    checkout_ref_safely, checkout_ref_to_worktree, commit_is_ancestor,
    export_fresh_baseline_bundle, export_git_objects_bundle, export_git_objects_bundle_for_refs,
    import_git_objects_bundle, import_p2p_bundle, restore_worktree_to_commit, SafeCheckoutOptions,
    SafeCheckoutOutcome,
};
pub use manifest::{
    create_signed_manifest, verify_and_decrypt_manifest, verify_manifest_signature,
    ManifestPayload, PackRecord, SignedManifest, MANIFEST_SIG_DOMAIN,
};
pub use worktree::{
    compute_commit_diff, compute_repo_diff, create_worktree_commit, inspect_repo_status,
    read_head_branch_ref, RepoWorktreeStatus, DIFF_TRUNCATION_MARKER, MAX_DIFF_OUTPUT_BYTES,
};

/// Errors returned by Netground VCS chunking, manifest, and Git bridge operations.
#[derive(Debug, Error)]
pub enum VcsError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("missing chunk: {0}")]
    MissingChunk(String),
    #[error("missing epoch key for epoch {0}")]
    MissingEpochKey(u64),
    #[error("chunk integrity mismatch: expected {expected}, got {actual}")]
    ChunkIntegrityMismatch { expected: String, actual: String },
    #[error("chunk epoch mismatch: expected {expected}, got {actual}")]
    ChunkEpochMismatch { expected: u64, actual: u64 },
    #[error("manifest epoch mismatch: expected {expected}, got {actual}")]
    ManifestEpochMismatch { expected: u64, actual: u64 },
    #[error("invalid bundle format: {0}")]
    InvalidBundle(String),
    #[error("object id mismatch: expected {expected}, got {actual}")]
    ObjectIdMismatch { expected: String, actual: String },
    #[error("invalid ref name: {0}")]
    InvalidRefName(String),
    #[error("invalid path in tree: {0}")]
    InvalidPath(String),
    #[error("working tree has uncommitted changes blocking checkout: {}", .paths.join(", "))]
    DirtyWorktree { paths: Vec<String> },
    #[error("non-fast-forward checkout refused (local HEAD {local_head}, target {remote_head})")]
    NonFastForward {
        local_head: String,
        remote_head: String,
    },
    #[error("untracked local files collide with incoming paths: {}", .paths.join(", "))]
    UntrackedCollision { paths: Vec<String> },
    #[error("git error: {0}")]
    Git(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
