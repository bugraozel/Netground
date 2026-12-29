//! `SyncTransport` async trait, shared wire DTOs, route contracts, and auth challenge helpers.

use async_trait::async_trait;
use ng_crypto::{
    EncryptedEnvelope, EpochBundle, HybridSignature, HybridSigningKeypair, HybridVerifyingKey,
};
use ng_social::SignedSocialEvent;
use ng_vcs::{EncryptedBlobChunk, SignedManifest};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::SyncError;

/// Domain separation label for hybrid PQC challenge-response authentication signatures.
pub const AUTH_CHALLENGE_SIG_DOMAIN: &str = "netground-v1-auth-challenge";

/// Content-Type header used for binary `postcard`-encoded blob upload and download bodies.
pub const BLOB_CONTENT_TYPE: &str = "application/octet-stream";

// Shared HTTP & WebSocket route patterns (Axum 0.8 `{param}` syntax).
pub const ROUTE_AUTH_REGISTER: &str = "/v1/auth/register";
pub const ROUTE_AUTH_CHALLENGE: &str = "/v1/auth/challenge";
pub const ROUTE_AUTH_VERIFY: &str = "/v1/auth/verify";
pub const ROUTE_REPOS: &str = "/v1/repos";
pub const ROUTE_REPO_EPOCHS: &str = "/v1/repos/{repo_id}/epochs";
pub const ROUTE_REPO_BLOBS: &str = "/v1/repos/{repo_id}/blobs";
pub const ROUTE_REPO_BLOBS_DOWNLOAD: &str = "/v1/repos/{repo_id}/blobs/download";
pub const ROUTE_REPO_MANIFEST: &str = "/v1/repos/{repo_id}/manifest";
pub const ROUTE_REPO_MANIFEST_LATEST: &str = "/v1/repos/{repo_id}/manifest/latest";
pub const ROUTE_REPO_SOCIAL: &str = "/v1/repos/{repo_id}/social";
pub const ROUTE_REPO_SNAPSHOTS: &str = "/v1/repos/{repo_id}/snapshots";
pub const ROUTE_WS_REPO: &str = "/v1/ws/{repo_id}";

/// Build the canonical path for epoch push/fetch routes.
pub fn repo_epochs_path(repo_id: Uuid) -> String {
    format!("/v1/repos/{repo_id}/epochs")
}

/// Build the canonical path for encrypted blob upload.
pub fn repo_blobs_path(repo_id: Uuid) -> String {
    format!("/v1/repos/{repo_id}/blobs")
}

/// Build the canonical path for encrypted blob download.
pub fn repo_blobs_download_path(repo_id: Uuid) -> String {
    format!("/v1/repos/{repo_id}/blobs/download")
}

/// Build the canonical path for CAS manifest push.
pub fn repo_manifest_path(repo_id: Uuid) -> String {
    format!("/v1/repos/{repo_id}/manifest")
}

/// Build the canonical path for fetching the latest signed manifest.
pub fn repo_manifest_latest_path(repo_id: Uuid) -> String {
    format!("/v1/repos/{repo_id}/manifest/latest")
}

/// Build the canonical path for social event push/fetch routes.
pub fn repo_social_path(repo_id: Uuid) -> String {
    format!("/v1/repos/{repo_id}/social")
}

/// Build the canonical path for snapshot creation/listing routes.
pub fn repo_snapshots_path(repo_id: Uuid) -> String {
    format!("/v1/repos/{repo_id}/snapshots")
}

/// Build the canonical path for repository WebSocket notifications.
pub fn ws_repo_path(repo_id: Uuid) -> String {
    format!("/v1/ws/{repo_id}")
}

/// Build the canonical message bytes signed with [`AUTH_CHALLENGE_SIG_DOMAIN`]:
/// `challenge_id (16 bytes) || nonce (32 bytes) || pubkey_hash (32 bytes)`.
pub fn auth_challenge_message(
    challenge_id: Uuid,
    nonce: &[u8; 32],
    pubkey_hash: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 32 + 32);
    out.extend_from_slice(challenge_id.as_bytes());
    out.extend_from_slice(nonce);
    out.extend_from_slice(pubkey_hash);
    out
}

/// Request payload for `POST /v1/auth/register`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub pubkey_hash: [u8; 32],
    pub verifying_key: HybridVerifyingKey,
    pub invite_code: Option<String>,
}

/// Request payload for `POST /v1/auth/challenge`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeRequest {
    pub pubkey_hash: [u8; 32],
}

/// Response payload for `POST /v1/auth/challenge`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChallengeResponse {
    pub challenge_id: Uuid,
    pub nonce: [u8; 32],
}

/// Request payload for `POST /v1/auth/verify`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyRequest {
    pub challenge_id: Uuid,
    pub pubkey_hash: [u8; 32],
    pub signature: HybridSignature,
}

/// Response payload for `POST /v1/auth/verify`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifyResponse {
    pub token: String,
}

/// Request payload for `POST /v1/repos`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateRepoRequest {
    pub initial_epoch: EpochBundle,
}

/// Request payload for `POST /v1/repos/{repo_id}/epochs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushEpochRequest {
    pub expected_epoch: u64,
    pub next_epoch: EpochBundle,
}

/// Payload for `POST /v1/repos/{repo_id}/blobs`, encoded with `postcard` under
/// [`BLOB_CONTENT_TYPE`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadBlobsRequest {
    pub blobs: Vec<EncryptedBlobChunk>,
}

/// Request payload for `POST /v1/repos/{repo_id}/blobs/download` (JSON request; response body is
/// `postcard`-encoded `Vec<EncryptedBlobChunk>` under [`BLOB_CONTENT_TYPE`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadBlobsRequest {
    pub blob_ids: Vec<[u8; 32]>,
}

/// Request payload for `POST /v1/repos/{repo_id}/manifest`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushManifestRequest {
    pub expected_seq: u64,
    pub manifest: SignedManifest,
}

/// Request payload for `POST /v1/repos/{repo_id}/social`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushSocialRequest {
    pub expected_seq: u64,
    pub event: SignedSocialEvent,
}

/// Request payload for `POST /v1/repos/{repo_id}/snapshots`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateSnapshotRequest {
    pub manifest_seq: u64,
    pub label_encrypted: EncryptedEnvelope,
}

/// Response body returned with HTTP `409 Conflict` on CAS races.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictResponse {
    pub server_seq: u64,
}

/// Server-recorded encrypted snapshot pointer referencing a manifest sequence number.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotRecord {
    pub snapshot_id: Uuid,
    pub repo_id: Uuid,
    pub manifest_seq: u64,
    pub created_at_unix: i64,
    pub label_encrypted: EncryptedEnvelope,
}

/// Category of real-time repository notification emitted over `/v1/ws/{repo_id}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignalKind {
    EpochUpdated,
    ManifestUpdated,
    SocialEventAppended,
    SnapshotCreated,
    ProfilesUpdated,
}

/// Real-time WebSocket notification frame emitted by `ng-server`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoSignal {
    pub repo_id: Uuid,
    pub kind: SignalKind,
    pub seq: u64,
}

/// Transport abstraction separating Netground client logic from the underlying sync backend.
#[async_trait]
pub trait SyncTransport: Send + Sync {
    async fn supports_chat_channels(&self, _repo_id: Uuid) -> Result<bool, SyncError> {
        Ok(false)
    }

    async fn supports_chat_moderation(&self, _repo_id: Uuid) -> Result<bool, SyncError> {
        Ok(false)
    }

    async fn fetch_profiles(
        &self,
        _repo_id: Uuid,
        _author: [u8; 32],
        _epoch: u64,
        _revision: u64,
        _request: bool,
    ) -> Result<Option<crate::profile_sync::ProfilePacket>, SyncError> {
        Ok(None)
    }

    async fn publish_profiles(
        &self,
        _packet: &crate::profile_sync::ProfilePacket,
    ) -> Result<(), SyncError> {
        Ok(())
    }

    async fn register_identity(
        &self,
        pubkey_hash: [u8; 32],
        verifying_key: &HybridVerifyingKey,
        invite_code: Option<&str>,
    ) -> Result<(), SyncError>;

    async fn authenticate(
        &self,
        pubkey_hash: [u8; 32],
        signer: &HybridSigningKeypair,
    ) -> Result<String, SyncError>;

    async fn create_repo(&self, initial_epoch: &EpochBundle) -> Result<(), SyncError>;

    async fn push_epoch(
        &self,
        expected_epoch: u64,
        next_epoch: &EpochBundle,
    ) -> Result<(), SyncError>;

    async fn fetch_epochs(
        &self,
        repo_id: Uuid,
        since_epoch: u64,
    ) -> Result<Vec<EpochBundle>, SyncError>;

    async fn upload_blobs(
        &self,
        repo_id: Uuid,
        blobs: &[EncryptedBlobChunk],
    ) -> Result<(), SyncError>;

    async fn download_blobs(
        &self,
        repo_id: Uuid,
        blob_ids: &[[u8; 32]],
    ) -> Result<Vec<EncryptedBlobChunk>, SyncError>;

    async fn push_manifest_cas(
        &self,
        expected_seq: u64,
        manifest: &SignedManifest,
    ) -> Result<(), SyncError>;

    async fn fetch_latest_manifest(
        &self,
        repo_id: Uuid,
    ) -> Result<Option<SignedManifest>, SyncError>;

    async fn push_social_event(
        &self,
        expected_seq: u64,
        event: &SignedSocialEvent,
    ) -> Result<(), SyncError>;

    async fn fetch_social_events(
        &self,
        repo_id: Uuid,
        since_seq: u64,
    ) -> Result<Vec<SignedSocialEvent>, SyncError>;

    async fn create_snapshot(
        &self,
        repo_id: Uuid,
        manifest_seq: u64,
        label_encrypted: &EncryptedEnvelope,
    ) -> Result<SnapshotRecord, SyncError>;

    async fn list_snapshots(&self, repo_id: Uuid) -> Result<Vec<SnapshotRecord>, SyncError>;
}
