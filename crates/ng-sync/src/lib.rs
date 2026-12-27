//! SyncTransport abstraction, anti-rollback pinning, and HTTP/WebSocket client for Netground.

use thiserror::Error;

pub mod http_ws;
pub mod pin;
pub mod profile_sync;
pub mod transport;

pub use http_ws::{validate_server_url, HttpWsTransport};
pub use pin::LocalStatePin;
pub use transport::{
    auth_challenge_message, repo_blobs_download_path, repo_blobs_path, repo_epochs_path,
    repo_manifest_latest_path, repo_manifest_path, repo_snapshots_path, repo_social_path,
    ws_repo_path, ChallengeRequest, ChallengeResponse, ConflictResponse, CreateRepoRequest,
    CreateSnapshotRequest, DownloadBlobsRequest, PushEpochRequest, PushManifestRequest,
    PushSocialRequest, RegisterRequest, RepoSignal, SignalKind, SnapshotRecord, SyncTransport,
    UploadBlobsRequest, VerifyRequest, VerifyResponse, AUTH_CHALLENGE_SIG_DOMAIN,
    BLOB_CONTENT_TYPE, ROUTE_AUTH_CHALLENGE, ROUTE_AUTH_REGISTER, ROUTE_AUTH_VERIFY, ROUTE_REPOS,
    ROUTE_REPO_BLOBS, ROUTE_REPO_BLOBS_DOWNLOAD, ROUTE_REPO_EPOCHS, ROUTE_REPO_MANIFEST,
    ROUTE_REPO_MANIFEST_LATEST, ROUTE_REPO_SNAPSHOTS, ROUTE_REPO_SOCIAL, ROUTE_WS_REPO,
};

pub const SYNC_PROTOCOL_VERSION: u8 = 1;

/// Errors returned by Netground transport and anti-rollback pinning operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SyncError {
    #[error("rollback detected: pinned seq {pinned_seq}, received seq {received_seq}")]
    RollbackDetected { pinned_seq: u64, received_seq: u64 },
    #[error("equivocation detected at seq {seq}")]
    EquivocationDetected {
        seq: u64,
        pinned_hash: [u8; 32],
        received_hash: [u8; 32],
    },
    #[error("conflict requires fetch: server seq is {server_seq}")]
    ConflictRequiresFetch { server_seq: u64 },
    #[error("unauthorized")]
    Unauthorized,
    #[error("forbidden")]
    Forbidden,
    #[error("not found")]
    NotFound,
    #[error("network error: {0}")]
    Network(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("invalid server URL: {0}")]
    InvalidUrl(String),
}
