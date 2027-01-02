//! Pure-Rust, Tauri-independent desktop backend service orchestrating `ng-core`, `ng-vcs`, and `ng-mcp`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use gix::ObjectId;
use ng_core::member_profiles::{ProfileRegistry, ProfileRequest};
use ng_core::store::MemberProfileDraft;
use ng_core::task_labels::TaskLabels;

mod attachments;
mod avatars;
mod channel_details;
mod invites;
mod marks;
mod private_channels;
mod work;
pub use attachments::{
    AttachmentPreviewView, AttachmentSendResult, AttachmentView, SavedAttachmentView,
};
pub use avatars::{MemberActivityView, MemberAvatarView};
pub use invites::{InviteAuditView, InviteGrantView, InviteOverviewView};
pub use private_channels::PrivateChannelView;
pub use work::{WorkCard, WorkChange, WorkDraft, WorkStatus};
mod project_status;
pub use marks::MessageMarks;
pub use project_status::{ProjectStatus, SyncState};
mod conversations;
mod leave;
mod p2p;
mod project_names;
pub use channel_details::ChannelDetails;
mod projects;
pub use conversations::Conversation;
pub use projects::ProjectLink;
mod worktree_tools;
use ng_core::{
    load_repo_state, CoreError, HumanApprovalGate, LocalRepoState, LocalStore, MemberInviteBundle,
    NetgroundClient, RepoInfo, RepoPolicyPatch, SecretVault,
};
use ng_crypto::{
    format_safety_number, open_envelope, unwrap_epoch_keys_for_member, AadContext,
    CodeHistoryPolicy, CryptoError, EpochBundle, HybridVerifyingKey, MemberEntry, ObjectType,
    RepoPolicy, Role, SocialHistoryPolicy, VcsEpochKey, PROTOCOL_VERSION,
};
use ng_mcp::{
    generate_client_config, AgentPolicy, AgentTier, AuditEntry, DesktopApprovalBridge,
    EncryptedAuditLog, GeneratedClientConfig, McpClientKind, McpError, McpPolicyStore,
};
use ng_social::{ReviewStatus, SocialEventKind, TaskLabelChange};
use ng_sync::{validate_server_url, HttpWsTransport, SnapshotRecord, SyncError};
use ng_vcs::{
    compute_commit_diff, compute_repo_diff, create_worktree_commit, inspect_repo_status,
    list_commit_history, list_tree_files, read_file_content, resolve_short_commit_hash,
    verify_and_decrypt_manifest, CommitSummary, FileContentView, ManifestPayload,
    RepoWorktreeStatus, ShortHashResolution, TreeFileEntry, VcsError,
};
use p2p::is_p2p;
pub use p2p::{DesktopEquivocation, DesktopP2pStatus, DesktopPeerView};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
pub use worktree_tools::{AiChangeSummary, TimeMachineResult};
use zeroize::Zeroizing;

const CONFIG_FILE_NAME: &str = "config.json";
const MAX_CHANNEL_NAME_LEN: usize = 48;
const MAX_INLINE_COMMIT_REFS: usize = 16;
const MAX_INLINE_COMMIT_LOOKUPS: usize = 16;
const MIN_INLINE_HASH_LEN: usize = 6;
const MAX_INLINE_HASH_LEN: usize = 40;
const MIN_REVIEW_OID_LEN: usize = 4;
const MAX_REVIEW_OID_LEN: usize = 40;
const MAX_PALETTE_RESULTS: usize = 50;
const MAX_PALETTE_FILES_PER_REPO: usize = 20;
const MAX_PALETTE_COMMITS_PER_REPO: usize = 30;
const STATUS_VERIFIED: &str = "Doğrulandı (Ed25519 + ML-DSA-65)";
const STATUS_UNSIGNED_LOCAL: &str = "Yerel Değişiklik — İmzalanmadı";
const STATUS_VERIFY_FAILED: &str = "Doğrulama Başarısız";
const SIGNATURE_SCHEME_LABEL: &str = "Ed25519 + ML-DSA-65";
const PQC_SUITE_LABEL: &str = "ML-KEM-768 + ML-DSA-65";

/// Built-in encrypted team channels available for every repository workspace.
pub const DEFAULT_CHANNELS: &[&str] = &["genel", "duyurular", "sistem-olaylari"];

/// Errors returned by [`DesktopBackend`] operations.
#[derive(Debug, Error)]
pub enum DesktopBackendError {
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error(transparent)]
    P2p(#[from] ng_p2p::P2pError),
    #[error("background operation failed: {0}")]
    Task(#[from] tokio::task::JoinError),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error(transparent)]
    Vcs(#[from] VcsError),
    #[error(transparent)]
    Mcp(#[from] McpError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("missing server URL: initialize identity or configure config.json")]
    MissingServerUrl,
    #[error("invalid server URL: {0}")]
    InvalidServerUrl(String),
    #[error("repository not tracked: {0}")]
    RepoNotFound(Uuid),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("AI endpoint request failed: {0}")]
    AiEndpoint(String),
}

/// Summary of the local identity shown in the sidebar and Security Center.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityOverview {
    pub pubkey_hash: String,
    pub short_fingerprint: String,
    pub has_root_identity: bool,
    pub pqc_suite: String,
}

/// Summary of a tracked encrypted repository displayed in the desktop workspace rail and sidebar.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceItem {
    pub repo_id: Uuid,
    pub repo_name: String,
    pub local_path: PathBuf,
    pub epoch: u64,
    pub manifest_seq: u64,
    pub social_seq: u64,
    pub state_root_fingerprint: Option<String>,
    pub strict_human_presence: bool,
    pub social_history_policy: String,
    pub code_history_policy: String,
    pub has_uncommitted_changes: bool,
    pub sync_mode: ng_core::RepoSyncMode,
    pub channels: Vec<String>,
}

/// Top-level state returned when loading or refreshing the desktop shell.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceOverview {
    #[serde(default)]
    pub project_links: Vec<ProjectLink>,
    pub workspaces: Vec<WorkspaceItem>,
    pub identity: Option<IdentityOverview>,
    pub server_url: Option<String>,
    pub pending_approvals: usize,
}

/// Zero-Trust cryptographic verification state for the active worktree or a specific commit.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoProofView {
    pub verified: bool,
    pub status_label: String,
    pub signature_scheme: String,
    pub key_commitment_verified: bool,
    pub epoch: u64,
    pub manifest_seq: u64,
    pub state_root_fingerprint: Option<String>,
    pub author_pubkey_hash: Option<String>,
    pub commit_oid: Option<String>,
    pub timestamp_unix: Option<i64>,
    pub changed_lines_added: usize,
    pub changed_lines_removed: usize,
}

/// Metadata for an encrypted `#` channel in a repository workspace.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelInfo {
    pub id: String,
    #[serde(default)]
    pub details: ChannelDetails,
    pub archived: bool,
    pub name: String,
    pub message_count: usize,
    #[serde(default)]
    pub resume: Conversation,
    #[serde(default)]
    pub unread: usize,
    pub is_default: bool,
    #[serde(default)]
    pub is_private: bool,
    #[serde(default)]
    pub channel_epoch: Option<u64>,
    #[serde(default)]
    pub private_members: Vec<String>,
    #[serde(default)]
    pub private_history_policy: Option<String>,
    #[serde(default)]
    pub private_can_send: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ChannelAction {
    Edit,
    Archive,
    Restore,
}

/// Verified, decrypted social feed or channel message with resolved inline `#hash` commit refs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelMessageView {
    pub seq: u64,
    pub epoch: u64,
    pub channel: String,
    pub kind: String,
    pub author_hint: String,
    pub author_pubkey_hash: String,
    pub created_at_unix: i64,
    pub message: String,
    pub commit_oid: Option<String>,
    pub file_path: Option<String>,
    pub line_range: Option<(u32, u32)>,
    pub review_status: Option<String>,
    pub verified: bool,
    pub event_hash_short: String,
    pub message_id: String,
    #[serde(default)]
    pub marks: MessageMarks,
    pub generation: u64,
    pub retracted: bool,
    pub can_edit: bool,
    pub can_retract: bool,
    pub mentions: Vec<String>,
    pub is_reply: bool,
    pub reply_to: Option<String>,
    pub hidden: bool,
    pub can_moderate: bool,
    pub inline_commit_refs: Vec<CommitSummary>,
    #[serde(default)]
    pub attachments: Vec<AttachmentView>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskLabelView {
    pub id: Uuid,
    pub name: String,
    pub member_hashes: Vec<String>,
}

/// Active member entry with symmetric Safety Number computed against the local identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberVerificationView {
    pub user_pubkey_hash: String,
    pub member_tag: String,
    pub profile_draft: Option<MemberProfileDraft>,
    pub confirmed_profile: Option<MemberProfileDraft>,
    pub can_confirm_profiles: bool,
    pub profile_registry_problem: bool,
    pub role: String,
    pub last_role_change_epoch: Option<u64>,
    pub device_count: usize,
    pub safety_number: String,
    pub is_self: bool,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum MemberProfileExchange {
    Request,
    Confirm { code: String },
    Export,
    Import { code: String },
    Handover { code: String },
}

/// Command palette (`Ctrl+K`) result item across repositories, files, commits, and channels.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaletteItem {
    pub kind: String,
    pub repo_id: Uuid,
    pub repo_name: String,
    pub title: String,
    pub subtitle: String,
    pub target: String,
}

/// Serializable receipt returned after pushing encrypted objects and manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushReceiptView {
    pub repo_id: Uuid,
    pub epoch: u64,
    pub manifest_seq: u64,
    pub state_root_fingerprint: String,
    pub uploaded_chunks: Option<usize>,
    pub ping_seq: Option<u64>,
}

/// Combined result returned after committing local edits and pushing them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitAndPushResult {
    pub commit_oid: String,
    pub changed_files_count: u32,
    pub receipt: PushReceiptView,
    pub warnings: Vec<String>,
}

/// Serializable summary returned after fetching remote state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchView {
    pub repo_id: Uuid,
    pub epoch: u64,
    pub manifest_seq: Option<u64>,
    pub new_social_events: usize,
    pub remote_refs: Vec<String>,
    pub warnings: Vec<String>,
    pub state_root_fingerprint: Option<String>,
}

/// Serializable summary returned after cloning or pulling a repository.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PullView {
    pub fetch: FetchView,
    pub checked_out_ref: Option<String>,
    pub checked_out_commit: Option<String>,
}

/// Server snapshot pointer with best-effort decrypted label.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotView {
    pub snapshot_id: Uuid,
    pub manifest_seq: u64,
    pub created_at_unix: i64,
    pub label: Option<String>,
}

/// Summary returned after exporting a `.ngbak` cold backup archive.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupExportView {
    pub repo_id: Uuid,
    pub epoch: u64,
    pub manifest_seq: Option<u64>,
    pub social_event_count: usize,
    pub chunk_count: usize,
    pub archive_bytes: u64,
    pub out_file: PathBuf,
}

/// Summary returned after restoring a `.ngbak` archive completely offline.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoredRepoView {
    pub repo_id: Uuid,
    pub repo_name: String,
    pub epoch: u64,
    pub manifest_seq: Option<u64>,
    pub checked_out_ref: Option<String>,
    pub checked_out_commit: Option<String>,
    pub restored_feed_count: usize,
}

/// Updated repository policy metadata after an epoch rotation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPolicyView {
    pub epoch: u64,
    pub social_history: String,
    pub code_history: String,
    pub strict_human_presence: bool,
}

/// Generated MCP client configuration snippet safe for display/export.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpConfigView {
    pub client: String,
    pub format: String,
    pub suggested_path_hint: String,
    pub snippet: String,
}

impl From<GeneratedClientConfig> for McpConfigView {
    fn from(cfg: GeneratedClientConfig) -> Self {
        Self {
            client: cfg.client.to_string(),
            format: cfg.format.to_owned(),
            suggested_path_hint: cfg.suggested_path_hint,
            snippet: cfg.snippet,
        }
    }
}

/// Tauri-independent desktop application backend sharing `<data_dir>` with `ng-cli`.
pub struct DesktopBackend {
    data_dir: PathBuf,
    vault: Arc<dyn SecretVault>,
    approval_gate: Arc<dyn HumanApprovalGate>,
    approval_bridge: Option<Arc<DesktopApprovalBridge>>,
    p2p: p2p::DesktopP2p,
    worktree_write: tokio::sync::Mutex<()>,
    task_label_write: tokio::sync::Mutex<()>,
    channel_write: tokio::sync::Mutex<()>,
    conversation_write: tokio::sync::Mutex<()>,
}

impl DesktopBackend {
    /// Create a backend bound to `data_dir`, using `vault` for keys and `approval_gate` for strict mode.
    pub fn new(
        data_dir: impl Into<PathBuf>,
        vault: Arc<dyn SecretVault>,
        approval_gate: Arc<dyn HumanApprovalGate>,
    ) -> Self {
        Self {
            data_dir: data_dir.into(),
            vault,
            approval_gate,
            approval_bridge: None,
            p2p: p2p::DesktopP2p::default(),
            worktree_write: tokio::sync::Mutex::new(()),
            task_label_write: tokio::sync::Mutex::new(()),
            channel_write: tokio::sync::Mutex::new(()),
            conversation_write: tokio::sync::Mutex::new(()),
        }
    }

    /// Attach a running [`DesktopApprovalBridge`] so overview reports live pending approvals.
    pub fn with_approval_bridge(mut self, bridge: Arc<DesktopApprovalBridge>) -> Self {
        self.approval_bridge = Some(bridge);
        self
    }

    /// Return the configured Netground data directory shared with `ng-cli`.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// Read `server_url` from `<data_dir>/config.json`, if present.
    pub fn server_url(&self) -> Result<Option<String>, DesktopBackendError> {
        load_server_config(&self.data_dir).map(|opt| opt.map(|(url, _)| url))
    }

    pub fn supports_stdio_mcp(&self, repo_id: Option<Uuid>) -> Result<bool, DesktopBackendError> {
        if let Some(repo_id) = repo_id {
            if is_p2p(&self.resolve_repo_path(repo_id)?)? {
                return Ok(false);
            }
        }
        Ok(self.server_url()?.is_some())
    }

    /// Validate, normalize, and atomically persist `server_url` to `<data_dir>/config.json`.
    pub fn set_server_url(&self, server_url: &str) -> Result<String, DesktopBackendError> {
        let (normalized, persist_allow) = resolve_server_url_for_write(&self.data_dir, server_url)?;
        write_server_config_checked(&self.data_dir, &normalized, persist_allow)?;
        Ok(normalized)
    }

    /// Return top-level workspace, identity, server, and pending approval status.
    pub async fn get_overview(&self) -> Result<WorkspaceOverview, DesktopBackendError> {
        let server_url = self.server_url()?;
        let identity = self.identity_overview()?;
        let mut project_links = self.project_links()?;
        let mut workspaces = Vec::with_capacity(project_links.len());
        for link in &mut project_links {
            if link.hidden || !link.connected {
                continue;
            }
            match self
                .build_workspace_item(&link.local_path, identity.is_some())
                .await
            {
                Ok(item) if item.repo_id == link.repo_id => {
                    link.repo_name.clone_from(&item.repo_name);
                    workspaces.push(item);
                }
                _ => link.connected = false,
            }
        }

        let pending_approvals = self
            .approval_bridge
            .as_ref()
            .map_or(0, |bridge| bridge.list_pending().len());

        Ok(WorkspaceOverview {
            project_links,
            workspaces,
            identity,
            server_url,
            pending_approvals,
        })
    }

    /// Generate and register a fresh hybrid-PQC identity against `server_url`.
    pub async fn init_identity(
        &self,
        server_url: &str,
        invite_code: Option<&str>,
    ) -> Result<IdentityOverview, DesktopBackendError> {
        let _guard = self.p2p.operations.lock().await;
        if LocalStore::new(&self.data_dir)
            .list_repos()?
            .iter()
            .any(|repo| repo.sync_mode == ng_core::RepoSyncMode::P2p)
        {
            return Err(DesktopBackendError::InvalidArgument("use a separate profile to create a new identity while P2P repositories are tracked".into()));
        }
        let (normalized, persist_allow) = resolve_server_url_for_write(&self.data_dir, server_url)?;
        let client = self.build_client(&normalized, persist_allow)?;
        let (bundle, _root) = client.init_identity(invite_code).await?;
        write_server_config_checked(&self.data_dir, &normalized, persist_allow)?;
        let pubkey_hash = hex_encode(&bundle.pubkey_hash);
        let short_fingerprint = pubkey_hash.chars().take(16).collect();
        let has_root_identity = self.vault.load_root_identity()?.is_some();
        Ok(IdentityOverview {
            pubkey_hash,
            short_fingerprint,
            has_root_identity,
            pqc_suite: PQC_SUITE_LABEL.to_owned(),
        })
    }

    /// Export this user's public invite bundle as pretty JSON, optionally writing atomically to `out_path`.
    pub fn export_invite_bundle(
        &self,
        out_path: Option<&Path>,
    ) -> Result<String, DesktopBackendError> {
        let client = self.build_offline_client();
        let bundle = client.export_member_invite_bundle()?;
        let json = serde_json::to_string_pretty(&bundle)?;
        if let Some(dest) = out_path {
            write_file_atomic(dest, json.as_bytes(), false)?;
        }
        Ok(json)
    }

    /// Seal the vault-stored `UserRootIdentity` into an Argon2id-encrypted Recovery Kit file.
    pub fn export_recovery_kit(
        &self,
        passphrase: &str,
        out_path: &Path,
    ) -> Result<PathBuf, DesktopBackendError> {
        if passphrase.is_empty() {
            return Err(DesktopBackendError::InvalidArgument(
                "recovery passphrase must not be empty".to_owned(),
            ));
        }
        let client = self.build_offline_client();
        let kit_bytes = client.export_recovery_kit(passphrase)?;
        write_file_atomic(out_path, &kit_bytes, true)?;
        Ok(out_path.to_path_buf())
    }

    /// Initialize a new encrypted repository and push epoch 0 to the configured server.
    pub async fn init_repo(
        &self,
        path: &Path,
        repo_name: &str,
        policy: RepoPolicy,
    ) -> Result<WorkspaceItem, DesktopBackendError> {
        if repo_name.trim().is_empty() {
            return Err(DesktopBackendError::InvalidArgument(
                "repository name must not be empty".to_owned(),
            ));
        }
        let client = self.build_authenticated_client().await?;
        let info = client.init_repo(path, repo_name.trim(), policy).await?;
        let has_uncommitted_changes = inspect_repo_status(&info.local_path)
            .map(|s| is_status_dirty(&s))
            .unwrap_or(false);
        Ok(workspace_item_from_info(
            info,
            has_uncommitted_changes,
            default_channel_names(),
        ))
    }

    /// Clone an encrypted repository by `repo_id` into `dest_path`.
    pub async fn clone_repo(
        &self,
        repo_id: Uuid,
        dest_path: &Path,
    ) -> Result<PullView, DesktopBackendError> {
        let client = self.build_authenticated_client().await?;
        let summary = client.clone_repo(repo_id, dest_path).await?;
        Ok(pull_view_from_summary(summary))
    }

    /// List regular files in the working tree (`rev == None`) or in revision `rev`.
    pub fn list_repo_files(
        &self,
        repo_id: Uuid,
        rev: Option<&str>,
    ) -> Result<Vec<TreeFileEntry>, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        Ok(list_tree_files(&repo_path, rev)?)
    }

    /// Read a strictly validated, size-bounded file preview from `repo_id`.
    pub fn read_repo_file(
        &self,
        repo_id: Uuid,
        rel_path: &str,
        rev: Option<&str>,
    ) -> Result<FileContentView, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        Ok(read_file_content(&repo_path, rel_path, rev)?)
    }

    /// Return working-tree status relative to `HEAD`.
    pub fn get_repo_status(
        &self,
        repo_id: Uuid,
    ) -> Result<RepoWorktreeStatus, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        Ok(inspect_repo_status(&repo_path)?)
    }

    /// Compute a bounded unified diff between revisions or against the working tree.
    pub fn get_repo_diff(
        &self,
        repo_id: Uuid,
        base_rev: Option<&str>,
        target_rev: Option<&str>,
    ) -> Result<String, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        Ok(compute_repo_diff(&repo_path, base_rev, target_rev)?)
    }

    /// Compute a bounded unified diff for `commit_oid` against its first parent,
    /// or against the empty tree when `commit_oid` is a root commit.
    pub fn get_commit_diff(
        &self,
        repo_id: Uuid,
        commit_oid: &str,
    ) -> Result<String, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        Ok(compute_commit_diff(&repo_path, commit_oid)?)
    }

    /// Return recent commit summaries reachable from `rev` (or `HEAD` when `None`).
    pub fn get_commit_history(
        &self,
        repo_id: Uuid,
        rev: Option<&str>,
        limit: usize,
    ) -> Result<Vec<CommitSummary>, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        Ok(list_commit_history(&repo_path, rev, limit)?)
    }

    /// Live Zero-Trust verification of the active worktree (`commit_oid == None`) or a specific commit.
    ///
    /// Never reports `verified: true` for uncommitted edits, unpushed local commits, missing manifests,
    /// or manifests whose hybrid Ed25519 + ML-DSA-65 signature or CMT-4 `key_commitment` fails live checks.
    pub fn get_crypto_proof(
        &self,
        repo_id: Uuid,
        commit_oid: Option<&str>,
    ) -> Result<CryptoProofView, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        let state = load_repo_state(&repo_path)?;
        let current_epoch = state.current_epoch()?.epoch;

        match commit_oid {
            Some(raw_oid) => {
                let summary = resolve_commit_summary(&repo_path, raw_oid)?;
                let (added, removed) = compute_commit_line_delta(&repo_path, &summary)?;
                self.build_commit_proof(
                    &repo_path,
                    &state,
                    current_epoch,
                    Some(&summary),
                    added,
                    removed,
                )
            }
            None => {
                let status = inspect_repo_status(&repo_path)?;
                if is_status_dirty(&status) {
                    let diff = compute_repo_diff(&repo_path, None, None)?;
                    let (added, removed) = count_diff_lines(&diff);
                    return Ok(unsigned_proof_view(
                        current_epoch,
                        state.pin.manifest_seq,
                        status.head_oid,
                        None,
                        added,
                        removed,
                    ));
                }

                let head_summary = match status.head_oid.as_deref() {
                    Some(oid) => Some(resolve_commit_summary(&repo_path, oid)?),
                    None => None,
                };
                let (added, removed) = match head_summary.as_ref() {
                    Some(summary) => compute_commit_line_delta(&repo_path, summary)?,
                    None => (0, 0),
                };
                self.build_commit_proof(
                    &repo_path,
                    &state,
                    current_epoch,
                    head_summary.as_ref(),
                    added,
                    removed,
                )
            }
        }
    }

    /// Commit dirty worktree edits (if any), then encrypt, hybrid-PQC sign, and push to `ng-server`.
    ///
    /// Authentication, write-membership checks, and `strict_human_presence` approval run before
    /// creating any local commit so denied, read-only, or unauthenticated attempts never leave an
    /// unintended commit on `HEAD`.
    pub async fn commit_and_push(
        &self,
        repo_id: Uuid,
        commit_message: &str,
        author_name: &str,
        author_email: &str,
        paths: Option<&[String]>,
        ping_message: Option<String>,
    ) -> Result<CommitAndPushResult, DesktopBackendError> {
        let _worktree = self.worktree_write.lock().await;
        let repo_path = self.resolve_repo_path(repo_id)?;
        let status = inspect_repo_status(&repo_path)?;
        let is_dirty = is_status_dirty(&status);
        if is_dirty && commit_message.trim().is_empty() {
            return Err(DesktopBackendError::InvalidArgument(
                "commit message must not be empty when worktree has changes".to_owned(),
            ));
        }

        let worktree = repo_path.clone();
        let message = commit_message.to_owned();
        let name = author_name.to_owned();
        let email = author_email.to_owned();
        let paths = paths.map(<[String]>::to_vec);
        self.publish_project(&repo_path, ping_message, move || {
            let status = inspect_repo_status(&worktree)?;
            if is_status_dirty(&status) {
                create_worktree_commit(&worktree, &message, &name, &email, paths.as_deref())
            } else {
                Ok((status.head_oid.unwrap_or_default(), 0))
            }
        })
        .await
    }

    pub async fn save_project_changes(
        &self,
        repo_id: Uuid,
        message: &str,
        author: &str,
        email: &str,
    ) -> Result<String, DesktopBackendError> {
        let _worktree = self.worktree_write.lock().await;
        let path = self.resolve_repo_path(repo_id)?;
        if message.trim().is_empty() || !is_status_dirty(&inspect_repo_status(&path)?) {
            return Err(DesktopBackendError::InvalidArgument(
                "a summary and unsaved changes are required".into(),
            ));
        }
        if is_p2p(&path)? {
            self.preflight_p2p_local_save(&path).await?;
        } else {
            self.build_authenticated_client()
                .await?
                .preflight_local_save(&path)
                .await?;
        }
        let (oid, _) = create_worktree_commit(&path, message, author, email, None)?;
        Ok(oid)
    }

    pub async fn publish_saved_changes(
        &self,
        repo_id: Uuid,
        expected_head: &str,
        ping_message: Option<String>,
    ) -> Result<CommitAndPushResult, DesktopBackendError> {
        let _worktree = self.worktree_write.lock().await;
        let path = self.resolve_repo_path(repo_id)?;
        let worktree = path.clone();
        let expected_head = expected_head.to_owned();
        self.publish_project(&path, ping_message, move || {
            let current = inspect_repo_status(&worktree)?.head_oid;
            if current.as_deref() != Some(expected_head.as_str()) {
                return Err(ng_vcs::VcsError::Git(
                    "saved version changed; review again".into(),
                ));
            }
            Ok((expected_head, 0))
        })
        .await
    }

    async fn publish_project(
        &self,
        repo_path: &Path,
        ping_message: Option<String>,
        prepare: impl FnOnce() -> Result<(String, u32), ng_vcs::VcsError> + Send + 'static,
    ) -> Result<CommitAndPushResult, DesktopBackendError> {
        if is_p2p(repo_path)? {
            return self
                .commit_and_push_p2p(repo_path, ping_message, prepare)
                .await;
        }
        let client = self.build_authenticated_client().await?;
        let preapproved_epoch = client
            .preflight_push(repo_path, ping_message.as_deref())
            .await?;
        let (commit_oid, changed_files_count) = prepare()?;

        let receipt = client
            .push_after_preflight(repo_path, ping_message, preapproved_epoch)
            .await?;
        Ok(CommitAndPushResult {
            commit_oid,
            changed_files_count,
            receipt: PushReceiptView {
                repo_id: receipt.repo_id,
                epoch: receipt.epoch,
                manifest_seq: receipt.manifest_seq,
                state_root_fingerprint: receipt.state_root_fingerprint,
                uploaded_chunks: Some(receipt.uploaded_chunks),
                ping_seq: receipt.ping_seq,
            },
            warnings: Vec::new(),
        })
    }

    /// Fetch and cryptographically verify remote epochs, manifest, packs, and social feed.
    pub async fn fetch_repo(&self, repo_id: Uuid) -> Result<FetchView, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        if is_p2p(&repo_path)? {
            return self.fetch_p2p(&repo_path).await;
        }
        let client = self.build_authenticated_client().await?;
        let summary = client.fetch(&repo_path).await?;
        Ok(fetch_view_from_summary(summary))
    }

    /// Fetch remote updates and check out the default branch into the local working tree.
    pub async fn pull_repo(&self, repo_id: Uuid) -> Result<PullView, DesktopBackendError> {
        self.pull_repo_ref(repo_id, None).await
    }

    pub async fn pull_repo_ref(
        &self,
        repo_id: Uuid,
        remote_ref: Option<&str>,
    ) -> Result<PullView, DesktopBackendError> {
        let _worktree = self.worktree_write.lock().await;
        let repo_path = self.resolve_repo_path(repo_id)?;
        if is_p2p(&repo_path)? {
            return self.pull_p2p(&repo_path, remote_ref).await;
        }
        if remote_ref.is_some() {
            return Err(DesktopBackendError::InvalidArgument(
                "explicit remote refs are available for P2P repositories".into(),
            ));
        }
        let client = self.build_authenticated_client().await?;
        let summary = client.pull(&repo_path).await?;
        Ok(pull_view_from_summary(summary))
    }

    /// List default and discovered encrypted `#` channels with message counts.
    pub async fn list_channels(
        &self,
        repo_id: Uuid,
    ) -> Result<Vec<ChannelInfo>, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        let items = self.feed_for_path(&repo_path).await?;
        let mut channels = self.with_conversations(repo_id, items.clone())?;
        let state = load_repo_state(&repo_path)?;
        let me = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        let ledger = self.project_private_ledger(&state, &items)?;
        for ch in ledger.channels.values().filter(|ch| ch.is_visible()) {
            let meta = ch.metadata.as_ref();
            channels.push(ChannelInfo {
                id: ch.channel_id.clone(),
                details: ChannelDetails {
                    topic: meta.map_or_else(String::new, |m| m.topic.clone()),
                    category: String::new(),
                    position: u16::MAX,
                },
                archived: false,
                name: meta.map_or_else(|| ch.channel_id.clone(), |m| m.title.clone()),
                message_count: ch.messages.len(),
                resume: Conversation::default(),
                unread: 0,
                is_default: false,
                is_private: true,
                channel_epoch: Some(ch.current_epoch),
                private_members: ch.members.iter().map(|h| hex_encode(h)).collect(),
                private_history_policy: Some(
                    match ch.history_policy {
                        SocialHistoryPolicy::FromJoin => "from_join",
                        SocialHistoryPolicy::Full => "full",
                    }
                    .to_owned(),
                ),
                private_can_send: ch.can_send(&me),
            });
        }
        Ok(channels)
    }

    /// Publish a channel change using the signed project membership.
    pub async fn update_chat_channel(
        &self,
        repo_id: Uuid,
        channel: Option<&str>,
        name: Option<&str>,
        archive: bool,
    ) -> Result<ChannelInfo, DesktopBackendError> {
        let action = if archive {
            ChannelAction::Archive
        } else {
            ChannelAction::Edit
        };
        self.write_chat_channel(repo_id, channel, name, action, None)
            .await
    }

    pub async fn restore_chat_channel(
        &self,
        repo_id: Uuid,
        channel: &str,
    ) -> Result<ChannelInfo, DesktopBackendError> {
        self.write_chat_channel(repo_id, Some(channel), None, ChannelAction::Restore, None)
            .await
    }

    pub async fn edit_channel_details(
        &self,
        repo_id: Uuid,
        channel: Option<&str>,
        name: &str,
        details: ChannelDetails,
    ) -> Result<ChannelInfo, DesktopBackendError> {
        self.write_chat_channel(
            repo_id,
            channel,
            Some(name),
            ChannelAction::Edit,
            Some(details),
        )
        .await
    }

    async fn write_chat_channel(
        &self,
        repo_id: Uuid,
        channel: Option<&str>,
        name: Option<&str>,
        action: ChannelAction,
        details: Option<ChannelDetails>,
    ) -> Result<ChannelInfo, DesktopBackendError> {
        let archive = action == ChannelAction::Archive;
        let restore = action == ChannelAction::Restore;
        let _write = self.channel_write.lock().await;
        let path = self.resolve_repo_path(repo_id)?;
        self.fetch_repo(repo_id).await?;
        let state = load_repo_state(&path)?;
        let epoch = state.current_epoch()?;
        let self_hash = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        if !epoch
            .member_role(&self_hash)
            .is_some_and(Role::can_moderate)
        {
            return Err(CoreError::Sync(SyncError::Forbidden).into());
        }
        let (channels, version) = channel_catalog(&self.feed_for_path(&path).await?);
        let name = name.map(channel_details::display).transpose()?;
        let channel = channel.map(normalize_channel_name).transpose()?;
        if channel
            .as_deref()
            .is_some_and(private_channels::is_private_channel_id)
        {
            return Err(DesktopBackendError::InvalidArgument(
                "Özel kanallar üye ve anahtar yöneticisinden güncellenmelidir.".into(),
            ));
        }
        let route = name.as_deref().map(channel_details::route);
        let id = channel
            .as_deref()
            .or(route.as_deref())
            .ok_or_else(|| DesktopBackendError::InvalidArgument("Kanal adı gerekli.".into()))?;
        if protected_channel(id) {
            return Err(DesktopBackendError::InvalidArgument(
                "Bu sistem kanalı düzenlenemez.".into(),
            ));
        }
        let current = channels.iter().find(|entry| entry.id == id);
        let invalid = |error: &str| DesktopBackendError::InvalidArgument(error.into());
        let mut result = match (channel.is_some(), current) {
            (true, Some(entry)) if entry.archived == restore => entry.clone(),
            (true, _) => return Err(invalid("Düzenlenebilir kanal bulunamadı.")),
            (false, Some(_)) => return Err(invalid("Bu kanal adı zaten kullanılıyor.")),
            (false, None) if action == ChannelAction::Edit => ChannelInfo {
                id: id.to_owned(),
                name: id.to_owned(),
                details: ChannelDetails::default(),
                archived: false,
                message_count: 0,
                resume: Conversation::default(),
                unread: 0,
                is_default: false,
                is_private: false,
                channel_epoch: None,
                private_members: Vec::new(),
                private_history_policy: None,
                private_can_send: false,
            },
            _ => return Err(invalid("Arşivlenecek kanalı seçin.")),
        };
        if let Some(name) = &name {
            result.name.clone_from(name);
        }
        if let Some(details) = details {
            result.details = details
                .normalized()
                .ok_or_else(|| invalid("invalid channel name"))?;
        }
        if (restore || name.is_some())
            && channels.iter().any(|entry| {
                entry.id != id && entry.name.to_lowercase() == result.name.to_lowercase()
            })
        {
            return Err(invalid("Bu kanal adı zaten kullanılıyor."));
        }
        if channel.is_some() && action == ChannelAction::Edit && name.is_none() {
            return Err(invalid("Yeni kanal adı gerekli."));
        }
        let revision = if version.0 == epoch.epoch {
            version
                .1
                .checked_add(1)
                .ok_or_else(|| invalid("Kanal güncellenemedi."))?
        } else {
            1
        };
        self.publish_chat_channels(
            &path,
            revision,
            if action == ChannelAction::Edit {
                channel_details::changes(&result)
            } else {
                vec![ng_social::ChatChannelChange {
                    id: result.id.clone(),
                    name: None,
                    archived: archive,
                }]
            },
        )
        .await?;
        result.archived = archive;
        Ok(result)
    }

    async fn publish_chat_channels(
        &self,
        path: &Path,
        revision: u64,
        channels: Vec<ng_social::ChatChannelChange>,
    ) -> Result<(), DesktopBackendError> {
        if is_p2p(path)? {
            self.send_p2p_event(path, SocialEventKind::ChatChannels { revision, channels })
                .await?;
        } else {
            self.build_authenticated_client()
                .await?
                .publish_chat_channels(path, revision, channels)
                .await?;
        }
        Ok(())
    }

    async fn require_open_chat_channel(
        &self,
        path: &Path,
        id: &str,
    ) -> Result<(), DesktopBackendError> {
        if !protected_channel(id)
            && channel_catalog(&self.feed_for_path(path).await?)
                .0
                .iter()
                .any(|channel| channel.id == id && channel.archived)
        {
            return Err(DesktopBackendError::InvalidArgument(
                "Bu kanal arşivlendi. Yeni mesaj gönderilemez.".into(),
            ));
        }
        Ok(())
    }

    /// Decrypt locally verified social feed messages, optionally filtered to a single `#channel`,
    /// and resolve inline `#a1b2c3` commit hash tokens into [`CommitSummary`] cards.
    pub async fn read_channel_messages(
        &self,
        repo_id: Uuid,
        channel_filter: Option<&str>,
    ) -> Result<Vec<ChannelMessageView>, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        self.require_conversation_access(repo_id)?;
        if channel_filter.is_some_and(private_channels::is_private_channel_id) {
            return Box::pin(
                self.read_private_channel_messages(repo_id, channel_filter.unwrap_or_default()),
            )
            .await;
        }
        let items = self.feed_for_path(&repo_path).await?;
        let state = load_repo_state(&repo_path)?;
        let marks = marks::Index::read(&state, &items);
        self.project_messages(&repo_path, &state, items, &marks, channel_filter)
    }

    fn project_messages(
        &self,
        repo_path: &std::path::Path,
        state: &LocalRepoState,
        mut items: Vec<ng_core::DecryptedFeedItem>,
        marks: &marks::Index,
        channel_filter: Option<&str>,
    ) -> Result<Vec<ChannelMessageView>, DesktopBackendError> {
        let normalized_filter = match channel_filter {
            Some(raw) => Some(normalize_channel_name(raw)?),
            None => None,
        };
        let changes = ng_core::chat::project(&mut items);
        let visibility = ng_core::chat_visibility(&items);
        let self_hash = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        let epoch = state.current_epoch()?;
        let can_write = epoch.member_role(&self_hash).is_some_and(Role::can_write);
        let can_moderate = state
            .current_epoch()?
            .member_role(&self_hash)
            .is_some_and(Role::can_moderate);
        let profiles = ProfileRegistry::new(&self.data_dir, &state.epochs)
            .and_then(|registry| {
                let _ = registry.merge_restored_snapshot(repo_path);
                registry.profiles()
            })
            .unwrap_or_default();
        let mut views = Vec::with_capacity(items.len());

        for item in items {
            let mut mentions = Vec::new();
            if let SocialEventKind::ChatNote { mentions: tags, .. } = &item.payload.kind {
                for hash in tags
                    .iter()
                    .filter_map(|tag| tag.strip_prefix("ng:mention:v1:"))
                    .take(32)
                {
                    if parse_hex_32(hash).is_ok_and(|id| epoch.member_role(&id).is_some())
                        && !mentions.iter().any(|s| s == hash)
                    {
                        mentions.push(hash.to_owned());
                    }
                }
            }
            let reply_to = match &item.payload.kind {
                SocialEventKind::ChatNote { mentions, .. } => mentions
                    .iter()
                    .find_map(|s| s.strip_prefix("ng:reply:v1:"))
                    .map(str::to_owned),
                _ => None,
            };
            let mut attachment_views = Vec::new();
            let (kind, raw_message, commit_oid, file_path, line_range, review_status) =
                match item.payload.kind {
                    SocialEventKind::CommitPing {
                        message,
                        commit_oid,
                        ..
                    } => ("commit_ping", message, Some(commit_oid), None, None, None),
                    SocialEventKind::ChatNote { message, .. } => {
                        ("chat_note", message, None, None, None, None)
                    }
                    SocialEventKind::AttachmentMessage {
                        channel_id,
                        caption,
                        attachments,
                    } => {
                        attachment_views = attachments
                            .iter()
                            .map(attachments::attachment_view_from_meta)
                            .collect();
                        let prefixed = if caption.is_empty() {
                            format!("[#{channel_id}] ")
                        } else {
                            format!("[#{channel_id}] {caption}")
                        };
                        ("attachment_message", prefixed, None, None, None, None)
                    }
                    SocialEventKind::ChatVisibility { .. }
                    | SocialEventKind::TaskLabels { .. }
                    | SocialEventKind::ChatChannels { .. }
                    | SocialEventKind::InviteLifecycle { .. }
                    | SocialEventKind::PrivateChannelEpoch { .. }
                    | SocialEventKind::PrivateChannelMessage { .. }
                    | SocialEventKind::PrivateChannelCarry { .. }
                    | SocialEventKind::PrivateChannelAttachment { .. }
                    | SocialEventKind::ProfileAvatar { .. } => continue,
                    SocialEventKind::ReviewComment {
                        commit_oid,
                        file_path,
                        start_line,
                        end_line,
                        body,
                        status,
                    } => {
                        let status_str = match status {
                            ReviewStatus::CommentOnly => "comment_only",
                            ReviewStatus::Lgtm => "lgtm",
                            ReviewStatus::ChangesRequested => "changes_requested",
                        };
                        (
                            "review_comment",
                            body,
                            Some(commit_oid),
                            Some(file_path),
                            Some((start_line, end_line)),
                            Some(status_str.to_owned()),
                        )
                    }
                };

            let (channel, message) = if kind == "review_comment" {
                ("genel".to_owned(), raw_message)
            } else {
                parse_channel_prefix(&raw_message)
            };

            if let Some(target) = normalized_filter.as_deref() {
                if channel != target {
                    continue;
                }
            }

            let hidden = kind == "chat_note"
                && visibility
                    .get(&item.event_hash)
                    .is_some_and(|change| change.hidden);
            let revision = changes.get(&item.event_hash).copied().unwrap_or_default();
            let retracted = revision.retracted;
            let can_retract = can_write
                && !hidden
                && !retracted
                && kind == "chat_note"
                && self_hash == item.author_pubkey_hash;
            // An edit must not republish pre-join text to a newer audience.
            let can_edit = can_retract
                && (epoch.policy.social_history == SocialHistoryPolicy::Full
                    || epoch.epoch == item.epoch);
            let message = if hidden || retracted {
                String::new()
            } else {
                message
            };
            let inline_commit_refs = extract_short_commit_refs(repo_path, &message);
            let event_hash_short = hex_encode(&item.event_hash[..8]);
            views.push(ChannelMessageView {
                seq: item.seq,
                epoch: item.epoch,
                channel,
                kind: kind.to_owned(),
                author_hint: profiles
                    .get(&item.author_pubkey_hash)
                    .map_or(item.payload.author_display_hint, |profile| {
                        profile.display_name.clone()
                    }),
                author_pubkey_hash: hex_encode(&item.author_pubkey_hash),
                created_at_unix: item.payload.created_at_unix,
                message,
                commit_oid,
                file_path,
                line_range,
                review_status,
                verified: true,
                event_hash_short,
                message_id: hex_encode(&item.event_hash),
                marks: MessageMarks::default(),
                mentions: if hidden || retracted || revision.generation > 0 {
                    Vec::new()
                } else {
                    mentions
                },
                generation: revision.generation,
                retracted,
                can_edit,
                can_retract,
                is_reply: !hidden && !retracted && reply_to.is_some(),
                reply_to,
                hidden,
                can_moderate: kind == "chat_note" && can_moderate,
                inline_commit_refs,
                attachments: attachment_views,
            });
        }

        marks.apply(&mut views, self_hash);
        let visible: std::collections::HashSet<_> = views
            .iter()
            .filter(|m| m.kind == "chat_note" && !m.hidden && !m.retracted)
            .map(|m| (m.channel.clone(), m.message_id.clone()))
            .collect();
        for view in &mut views {
            view.reply_to = view.reply_to.take().filter(|id| {
                view.is_reply
                    && id != &view.message_id
                    && visible.contains(&(view.channel.clone(), id.clone()))
            });
        }
        Ok(views)
    }

    /// Change the visibility of an existing, verified chat message.
    pub async fn set_chat_message_hidden(
        &self,
        repo_id: Uuid,
        message_id: &str,
        hidden: bool,
    ) -> Result<(), DesktopBackendError> {
        let target = parse_hex_32(message_id)?;
        let path = self.resolve_repo_path(repo_id)?;
        self.fetch_repo(repo_id).await?;
        let state = load_repo_state(&path)?;
        let self_hash = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        let epoch = state.current_epoch()?;
        if !epoch
            .member_role(&self_hash)
            .is_some_and(Role::can_moderate)
        {
            return Err(CoreError::Sync(ng_sync::SyncError::Forbidden).into());
        }
        let items = self.feed_for_path(&path).await?;
        if !items.iter().any(|item| {
            item.event_hash == target
                && !ng_core::chat::is_control_note(&item.payload.kind)
                && matches!(item.payload.kind, SocialEventKind::ChatNote { .. })
        }) {
            return Err(DesktopBackendError::InvalidArgument(
                "Sohbet mesajı bulunamadı.".into(),
            ));
        }
        let visibility = ng_core::chat_visibility(&items);
        let previous = visibility.get(&target);
        if previous.is_some_and(|change| change.hidden) == hidden {
            return Ok(());
        }
        let generation = previous
            .filter(|change| change.epoch == epoch.epoch)
            .map_or(0, |change| change.generation)
            .checked_add(1)
            .ok_or_else(|| {
                DesktopBackendError::InvalidArgument("Mesaj görünürlüğü güncellenemedi.".into())
            })?;
        let kind = SocialEventKind::ChatVisibility {
            target,
            generation,
            hidden,
        };
        if is_p2p(&path)? {
            self.send_p2p_event(&path, kind).await?;
        } else {
            self.build_authenticated_client()
                .await?
                .publish_chat_visibility(&path, target, generation, hidden)
                .await?;
        }
        Ok(())
    }

    /// Send an encrypted message tagged with `[#<channel>] ` inside `SocialEventKind::ChatNote`.
    pub async fn send_channel_message(
        &self,
        repo_id: Uuid,
        channel: &str,
        message: &str,
    ) -> Result<u64, DesktopBackendError> {
        self.post_message(repo_id, channel, message, None, &[])
            .await
    }

    pub async fn reply_to_message(
        &self,
        repo_id: Uuid,
        channel: &str,
        message: &str,
        target: &str,
    ) -> Result<u64, DesktopBackendError> {
        self.post_message(repo_id, channel, message, Some(target), &[])
            .await
    }

    pub async fn post_message(
        &self,
        repo_id: Uuid,
        channel: &str,
        message: &str,
        reply_to: Option<&str>,
        members: &[String],
    ) -> Result<u64, DesktopBackendError> {
        let normalized = normalize_channel_name(channel)?;
        if message.trim().is_empty() {
            return Err(DesktopBackendError::InvalidArgument(
                "message must not be empty".to_owned(),
            ));
        }
        let repo_path = self.resolve_repo_path(repo_id)?;
        let _write = self.channel_write.lock().await;
        if private_channels::is_private_channel_id(&normalized) {
            return Box::pin(self.send_private_channel_message(&repo_path, &normalized, message))
                .await;
        }
        self.require_open_chat_channel(&repo_path, &normalized)
            .await?;
        let mut mentions = Vec::new();
        if !members.is_empty() {
            let state = load_repo_state(&repo_path)?;
            let epoch = state.current_epoch()?;
            for member in members {
                let id = parse_hex_32(member)?;
                if epoch.member_role(&id).is_none() || members.len() > 32 {
                    return Err(DesktopBackendError::InvalidArgument(
                        "Unknown mention".into(),
                    ));
                }
                let tag = format!("ng:mention:v1:{}", hex_encode(&id));
                if !mentions.contains(&tag) {
                    mentions.push(tag);
                }
            }
        }
        if let Some(target) = reply_to {
            if !Box::pin(self.read_channel_messages(repo_id, Some(&normalized)))
                .await?
                .iter()
                .any(|m| {
                    m.kind == "chat_note" && !m.hidden && !m.retracted && m.message_id == target
                })
            {
                return Err(DesktopBackendError::InvalidArgument(
                    "reply source unavailable".to_owned(),
                ));
            }
            mentions.push(format!("ng:reply:v1:{target}"));
        }
        Box::pin(self.send_tagged(&repo_path, &normalized, message, mentions)).await
    }

    pub async fn revise_message(
        &self,
        repo_id: Uuid,
        channel: &str,
        target: &str,
        expected_generation: u64,
        replacement: Option<&str>,
    ) -> Result<u64, DesktopBackendError> {
        let normalized = normalize_channel_name(channel)?;
        let _write = self.channel_write.lock().await;
        let path = self.resolve_repo_path(repo_id)?;
        self.require_open_chat_channel(&path, &normalized).await?;
        let source = Box::pin(self.read_channel_messages(repo_id, Some(&normalized)))
            .await?
            .into_iter()
            .find(|m| {
                m.message_id == target
                    && m.generation == expected_generation
                    && if replacement.is_some() {
                        m.can_edit
                    } else {
                        m.can_retract
                    }
            })
            .ok_or_else(|| {
                DesktopBackendError::InvalidArgument(
                    "Mesaj değişti veya bu işlem için izniniz yok.".into(),
                )
            })?;
        let generation = source
            .generation
            .checked_add(1)
            .ok_or_else(|| DesktopBackendError::InvalidArgument("Invalid revision".into()))?;
        let (status, tag) = match replacement {
            Some(text) if text.trim().is_empty() => {
                return Err(DesktopBackendError::InvalidArgument("Empty message".into()))
            }
            Some(text) => (
                "[edited]",
                format!("ng:edit:v1:{target}:{generation}:{text}"),
            ),
            None => (
                "[retracted]",
                format!("ng:retract:v1:{target}:{generation}"),
            ),
        };
        Box::pin(self.send_tagged(&path, &normalized, status, vec![tag])).await
    }

    async fn send_tagged(
        &self,
        repo_path: &std::path::Path,
        normalized: &str,
        message: &str,
        mentions: Vec<String>,
    ) -> Result<u64, DesktopBackendError> {
        let encoded = format!("[#{normalized}] {message}");
        if is_p2p(repo_path)? {
            return self
                .send_p2p_event(
                    repo_path,
                    SocialEventKind::ChatNote {
                        message: encoded,
                        mentions,
                    },
                )
                .await;
        }
        let client = self.build_authenticated_client().await?;
        Ok(client
            .send_tagged_chat_note(repo_path, &encoded, mentions)
            .await?)
    }

    /// Send an encrypted commit ping (or unprefixed chat note) to the team feed.
    pub async fn send_commit_ping(
        &self,
        repo_id: Uuid,
        message: &str,
        commit_oid: Option<String>,
    ) -> Result<u64, DesktopBackendError> {
        if message.trim().is_empty() {
            return Err(DesktopBackendError::InvalidArgument(
                "message must not be empty".to_owned(),
            ));
        }
        let repo_path = self.resolve_repo_path(repo_id)?;
        let _write = self.channel_write.lock().await;
        self.require_open_chat_channel(&repo_path, &parse_channel_prefix(message).0)
            .await?;
        if is_p2p(&repo_path)? {
            let kind = if let Some(commit_oid) = commit_oid {
                SocialEventKind::CommitPing {
                    message: message.to_owned(),
                    commit_oid,
                    changed_files_count: 0,
                    mentions: vec![],
                }
            } else {
                SocialEventKind::ChatNote {
                    message: message.to_owned(),
                    mentions: vec![],
                }
            };
            return self.send_p2p_event(&repo_path, kind).await;
        }
        let client = self.build_authenticated_client().await?;
        Ok(client.send_ping(&repo_path, message, commit_oid).await?)
    }

    /// Send an encrypted line-scoped code review comment bridging Code Mode and Chat Mode.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_review_comment(
        &self,
        repo_id: Uuid,
        commit_oid: String,
        file_path: String,
        start_line: u32,
        end_line: u32,
        body: String,
        status: ReviewStatus,
    ) -> Result<u64, DesktopBackendError> {
        let commit_oid = validate_review_commit_oid(&commit_oid)?;
        let file_path = validate_review_file_path(&file_path)?;
        if body.trim().is_empty() {
            return Err(DesktopBackendError::InvalidArgument(
                "review comment body must not be empty".to_owned(),
            ));
        }
        if start_line == 0 || end_line < start_line {
            return Err(DesktopBackendError::InvalidArgument(
                "invalid line range: start_line must be >= 1 and end_line >= start_line".to_owned(),
            ));
        }
        let repo_path = self.resolve_repo_path(repo_id)?;
        if is_p2p(&repo_path)? {
            return self
                .send_p2p_event(
                    &repo_path,
                    SocialEventKind::ReviewComment {
                        commit_oid,
                        file_path,
                        start_line,
                        end_line,
                        body,
                        status,
                    },
                )
                .await;
        }
        let client = self.build_authenticated_client().await?;
        Ok(client
            .send_review_comment(
                &repo_path, commit_oid, file_path, start_line, end_line, body, status,
            )
            .await?)
    }

    /// List active repository members with live symmetric Safety Numbers.
    pub fn list_repo_members(
        &self,
        repo_id: Uuid,
    ) -> Result<Vec<MemberVerificationView>, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        let state = load_repo_state(&repo_path)?;
        let current_epoch = state.current_epoch()?;
        let self_root = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?;
        let self_hash = self_root.pubkey_hash();
        let store = LocalStore::new(&self.data_dir);
        let registry = ProfileRegistry::new(&self.data_dir, &state.epochs)?;
        let restore_problem = registry.merge_restored_snapshot(&repo_path).is_err();
        let verified_profiles = registry.profiles();
        let profile_registry_problem = restore_problem || verified_profiles.is_err();
        let profiles = verified_profiles.unwrap_or_default();
        let device = self.vault.load_device_identity()?;

        let mut members = Vec::with_capacity(current_epoch.members.len());
        for member in &current_epoch.members {
            let is_self = member.user_pubkey_hash == self_hash;
            let role = match member.role {
                Role::Admin => "Admin",
                Role::Member => "Member",
                Role::ReadOnly => "ReadOnly",
                Role::Moderator => "Moderator",
            };
            let last_role_change_epoch = state.epochs.windows(2).rev().find_map(|pair| {
                match (
                    pair[0].member_role(&member.user_pubkey_hash),
                    pair[1].member_role(&member.user_pubkey_hash),
                ) {
                    (Some(before), Some(after)) if before != after => Some(pair[1].epoch),
                    _ => None,
                }
            });
            members.push(MemberVerificationView {
                user_pubkey_hash: hex_encode(&member.user_pubkey_hash),
                member_tag: state.member_tag(&member.user_pubkey_hash),
                profile_draft: if is_self {
                    store.load_member_profile_draft(repo_id, &self_hash)?
                } else {
                    None
                },
                confirmed_profile: profiles.get(&member.user_pubkey_hash).cloned(),
                can_confirm_profiles: is_self
                    && device
                        .as_ref()
                        .is_some_and(|device| registry.can_confirm(device)),
                profile_registry_problem: is_self && profile_registry_problem,
                role: role.to_owned(),
                last_role_change_epoch,
                device_count: member.devices.len(),
                safety_number: format_safety_number(&self_root, &member.user_public),
                is_self,
            });
        }
        Ok(members)
    }

    /// Store only the current member's local draft. This never reserves a username.
    pub fn save_member_profile_draft(
        &self,
        repo_id: Uuid,
        display_name: &str,
        requested_username: &str,
    ) -> Result<MemberProfileDraft, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        let state = load_repo_state(&repo_path)?;
        let hash = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        if state.current_epoch()?.member_role(&hash).is_none() {
            return Err(CoreError::InvalidArgument("Bu projede üye kaydın yok.".into()).into());
        }
        Ok(LocalStore::new(&self.data_dir).save_member_profile_draft(
            repo_id,
            &hash,
            display_name,
            requested_username,
        )?)
    }

    /// Exchange signed profile data explicitly, using the same verified project membership in
    /// Server and P2P projects. The transfer code contains project profile metadata.
    pub fn exchange_member_profile(
        &self,
        repo_id: Uuid,
        exchange: MemberProfileExchange,
    ) -> Result<Option<String>, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        let state = load_repo_state(&repo_path)?;
        let member_hash = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        let device = self
            .vault
            .load_device_identity()?
            .ok_or(CoreError::IdentityNotInitialized)?;
        let authorized = state.current_epoch()?.members.iter().any(|member| {
            member.user_pubkey_hash == member_hash
                && member.devices.iter().any(|entry| {
                    entry.device_id == device.device_id
                        && &entry.signing_vk == device.signing.verifying_key()
                })
        });
        if !authorized {
            return Err(CoreError::InvalidArgument(
                "Bu cihazın proje üyeliği doğrulanamadı.".into(),
            )
            .into());
        }
        let registry = ProfileRegistry::new(&self.data_dir, &state.epochs)?;
        registry.merge_restored_snapshot(&repo_path)?;
        let export = || {
            registry
                .export()
                .map(|data| Some(format!("NGP1.{}", URL_SAFE_NO_PAD.encode(data))))
        };
        let decode = |code: &str, prefix: &str, limit: usize| -> Result<Vec<u8>, CoreError> {
            let value = code
                .trim()
                .strip_prefix(prefix)
                .filter(|value| value.len() <= limit)
                .ok_or_else(|| CoreError::InvalidArgument("Profil kodu geçersiz.".into()))?;
            URL_SAFE_NO_PAD
                .decode(value)
                .map_err(|_| CoreError::InvalidArgument("Profil kodu geçersiz.".into()))
        };
        match exchange {
            MemberProfileExchange::Request => {
                let profile = LocalStore::new(&self.data_dir)
                    .load_member_profile_draft(repo_id, &member_hash)?
                    .ok_or_else(|| {
                        CoreError::InvalidArgument("Önce profil taslağını kaydet.".into())
                    })?;
                let request = registry.request(member_hash, &device, profile)?;
                if registry.can_confirm(&device) {
                    registry.confirm(&request, &device)?;
                    return Ok(None);
                }
                registry.queue_request(&request)?;
                let data = postcard::to_allocvec(&request)
                    .map_err(|error| CoreError::Store(error.to_string()))?;
                Ok(Some(format!("NGR1.{}", URL_SAFE_NO_PAD.encode(data))))
            }
            MemberProfileExchange::Confirm { code } => {
                let bytes = decode(&code, "NGR1.", 8 * 1024)?;
                let (request, extra): (ProfileRequest, _) = postcard::take_from_bytes(&bytes)
                    .map_err(|_| CoreError::InvalidArgument("Profil isteği geçersiz.".into()))?;
                if !extra.is_empty() {
                    return Err(CoreError::InvalidArgument("Profil isteği geçersiz.".into()).into());
                }
                registry.confirm(&request, &device)?;
                Ok(export()?)
            }
            MemberProfileExchange::Export => Ok(export()?),
            MemberProfileExchange::Import { code } => {
                registry.import(&decode(&code, "NGP1.", 12 * 1024 * 1024)?)?;
                Ok(None)
            }
            MemberProfileExchange::Handover { code } => {
                if code.len() > 32 * 1024 {
                    return Err(CoreError::InvalidArgument(
                        "Yönetici kimlik kodu çok uzun.".into(),
                    )
                    .into());
                }
                let bundle: MemberInviteBundle = serde_json::from_str(&code).map_err(|_| {
                    CoreError::InvalidArgument("Yönetici kimlik kodu geçersiz.".into())
                })?;
                let next_hash = bundle.pubkey_hash();
                let next_device = &bundle.device_public;
                let match_member = state.current_epoch()?.members.iter().any(|entry| {
                    entry.user_pubkey_hash == next_hash
                        && entry.role == Role::Admin
                        && entry.devices.contains(next_device)
                });
                if !match_member {
                    return Err(CoreError::InvalidArgument(
                        "Onay görevi yalnızca kayıtlı bir yönetici cihazına devredilebilir.".into(),
                    )
                    .into());
                }
                registry.handover(&device, next_hash, next_device.device_id)?;
                Ok(export()?)
            }
        }
    }

    /// Case-insensitive bounded Command Palette search across repos, files, commits, and channels.
    pub async fn search_palette(
        &self,
        query: &str,
    ) -> Result<Vec<PaletteItem>, DesktopBackendError> {
        let needle = query.trim().to_ascii_lowercase();
        let entries = self.visible_entries()?;
        let has_identity = self.vault.load_root_public()?.is_some()
            && self.vault.load_device_identity()?.is_some();
        let mut results = Vec::new();

        for entry in entries {
            if results.len() >= MAX_PALETTE_RESULTS {
                break;
            }
            if !entry
                .local_path
                .join(".netground")
                .join("repo.bin")
                .exists()
            {
                continue;
            }
            let Ok(state) = entry.verified_state() else {
                continue;
            };
            let Ok(current_epoch) = state.current_epoch() else {
                continue;
            };
            let feed = if has_identity {
                self.feed_for_path(&entry.local_path)
                    .await
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let repo_name = project_names::projected(&state, &feed)
                .map_or_else(|| state.repo_name.clone(), |(_, _, name)| name.to_owned());

            if needle.is_empty() || repo_name.to_ascii_lowercase().contains(&needle) {
                results.push(PaletteItem {
                    kind: "repo".to_owned(),
                    repo_id: entry.repo_id,
                    repo_name: repo_name.clone(),
                    title: repo_name.clone(),
                    subtitle: format!("Epoch {} · {}", current_epoch.epoch, entry.repo_id),
                    target: entry.repo_id.to_string(),
                });
            }

            if results.len() >= MAX_PALETTE_RESULTS {
                break;
            }

            let channels = if has_identity {
                channel_catalog(&feed).0
            } else {
                channel_catalog(&[]).0
            };
            for ch in channels {
                if results.len() >= MAX_PALETTE_RESULTS {
                    break;
                }
                if needle.is_empty() || ch.name.to_ascii_lowercase().contains(&needle) {
                    results.push(PaletteItem {
                        kind: "channel".to_owned(),
                        repo_id: entry.repo_id,
                        repo_name: repo_name.clone(),
                        title: format!("#{}", ch.name),
                        subtitle: if ch.archived {
                            format!("{repo_name} · Arşivlenen kanal")
                        } else {
                            format!("{repo_name} şifreli kanal")
                        },
                        target: ch.id,
                    });
                }
            }

            if results.len() >= MAX_PALETTE_RESULTS {
                break;
            }

            if let Ok(files) = list_tree_files(&entry.local_path, None) {
                let mut matched = 0usize;
                for file in files {
                    if matched >= MAX_PALETTE_FILES_PER_REPO || results.len() >= MAX_PALETTE_RESULTS
                    {
                        break;
                    }
                    if !needle.is_empty() && file.path.to_ascii_lowercase().contains(&needle) {
                        results.push(PaletteItem {
                            kind: "file".to_owned(),
                            repo_id: entry.repo_id,
                            repo_name: repo_name.clone(),
                            title: file.path.clone(),
                            subtitle: format!("{repo_name} · {} bayt", file.size_bytes),
                            target: file.path,
                        });
                        matched += 1;
                    }
                }
            }

            if results.len() >= MAX_PALETTE_RESULTS {
                break;
            }

            if let Ok(commits) =
                list_commit_history(&entry.local_path, None, MAX_PALETTE_COMMITS_PER_REPO)
            {
                for commit in commits {
                    if results.len() >= MAX_PALETTE_RESULTS {
                        break;
                    }
                    if !needle.is_empty()
                        && (commit.short_oid.to_ascii_lowercase().contains(&needle)
                            || commit.oid.to_ascii_lowercase().contains(&needle)
                            || commit
                                .message_summary
                                .to_ascii_lowercase()
                                .contains(&needle)
                            || commit.author_name.to_ascii_lowercase().contains(&needle))
                    {
                        results.push(PaletteItem {
                            kind: "commit".to_owned(),
                            repo_id: entry.repo_id,
                            repo_name: repo_name.clone(),
                            title: format!("#{} {}", commit.short_oid, commit.message_summary),
                            subtitle: format!("{repo_name} · {}", commit.author_name),
                            target: commit.oid,
                        });
                    }
                }
            }
        }

        results.truncate(MAX_PALETTE_RESULTS);
        Ok(results)
    }

    /// List server snapshots for `repo_id`, decrypting labels whenever the epoch key is held locally.
    pub async fn list_snapshots(
        &self,
        repo_id: Uuid,
    ) -> Result<Vec<SnapshotView>, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        let state = load_repo_state(&repo_path)?;
        if state.sync_mode == ng_core::RepoSyncMode::P2p {
            return Ok(Vec::new());
        }
        let client = self.build_authenticated_client().await?;
        let records = client.list_server_snapshots(&repo_path).await?;
        let vcs_keys = self.unwrap_vcs_keys_if_available(&state.epochs)?;
        Ok(records
            .into_iter()
            .map(|r| snapshot_view_from_record(repo_id, r, &vcs_keys))
            .collect())
    }

    /// Create an immutable server snapshot pointer with an AEAD-encrypted label.
    pub async fn create_snapshot(
        &self,
        repo_id: Uuid,
        label: &str,
    ) -> Result<SnapshotView, DesktopBackendError> {
        if label.trim().is_empty() {
            return Err(DesktopBackendError::InvalidArgument(
                "snapshot label must not be empty".to_owned(),
            ));
        }
        let repo_path = self.resolve_repo_path(repo_id)?;
        if is_p2p(&repo_path)? {
            return Err(DesktopBackendError::InvalidArgument(
                "P2P repositories use cold backup exports".into(),
            ));
        }
        let client = self.build_authenticated_client().await?;
        let record = client.create_server_snapshot(&repo_path, label).await?;
        Ok(SnapshotView {
            snapshot_id: record.snapshot_id,
            manifest_seq: record.manifest_seq,
            created_at_unix: record.created_at_unix,
            label: Some(label.to_owned()),
        })
    }

    /// Export a self-contained, PQC-signed `.ngbak` cold backup archive for `repo_id`.
    pub async fn export_cold_backup(
        &self,
        repo_id: Uuid,
        out_file: &Path,
    ) -> Result<BackupExportView, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        if is_p2p(&repo_path)? {
            return Box::pin(self.export_p2p_backup(&repo_path, out_file)).await;
        }
        let client = self.build_authenticated_client().await?;
        let summary = client.export_cold_backup(&repo_path, out_file).await?;
        Ok(BackupExportView {
            repo_id: summary.repo_id,
            epoch: summary.epoch,
            manifest_seq: summary.manifest_seq,
            social_event_count: summary.social_event_count,
            chunk_count: summary.chunk_count,
            archive_bytes: summary.archive_bytes,
            out_file: summary.out_file,
        })
    }

    /// Restore a `.ngbak` cold backup completely offline using a Recovery Kit file and register it.
    pub async fn restore_cold_backup(
        &self,
        backup_file: &Path,
        recovery_kit_path: &Path,
        passphrase: &str,
        dest_dir: &Path,
    ) -> Result<RestoredRepoView, DesktopBackendError> {
        let recovery_kit_bytes = Zeroizing::new(std::fs::read(recovery_kit_path)?);
        use std::io::Read as _;
        let mut header = [0; 8];
        if std::fs::File::open(backup_file)?
            .read_exact(&mut header)
            .is_ok()
            && &header == ng_core::backup::COLD_BACKUP_V2_MAGIC
        {
            return Box::pin(self.restore_p2p_backup(
                backup_file,
                dest_dir,
                &recovery_kit_bytes,
                passphrase,
            ))
            .await;
        }
        let client = self.build_offline_client();
        let restored = client
            .restore_cold_backup_with_gate(backup_file, &recovery_kit_bytes, passphrase, dest_dir)
            .await?;
        LocalStore::new(&self.data_dir).register_repo(ng_core::RepoRegistryEntry {
            repo_id: restored.repo_id,
            repo_name: restored.repo_name.clone(),
            local_path: dest_dir.to_path_buf(),
            sync_mode: ng_core::RepoSyncMode::Server,
        })?;
        Ok(RestoredRepoView {
            repo_id: restored.repo_id,
            repo_name: restored.repo_name,
            epoch: restored.epoch,
            manifest_seq: restored.manifest_seq,
            checked_out_ref: restored.checked_out_ref,
            checked_out_commit: restored.checked_out_commit,
            restored_feed_count: restored.restored_feed_items.len(),
        })
    }

    /// Update repository policy by rotating to a new signed epoch.
    pub async fn update_repo_policy(
        &self,
        repo_id: Uuid,
        patch: RepoPolicyPatch,
    ) -> Result<RepoPolicyView, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        let (epoch, applied) = if is_p2p(&repo_path)? {
            self.update_p2p_policy(&repo_path, patch).await?
        } else {
            self.build_authenticated_client()
                .await?
                .update_repo_policy_patch(&repo_path, patch)
                .await?
        };
        Ok(RepoPolicyView {
            epoch,
            social_history: format_social_policy(applied.social_history).to_owned(),
            code_history: format_code_policy(applied.code_history).to_owned(),
            strict_human_presence: applied.strict_human_presence,
        })
    }

    /// Invite a teammate from their exported JSON invite bundle and rotate epoch keys.
    pub async fn invite_member(
        &self,
        repo_id: Uuid,
        invite_json: &str,
        role: Role,
    ) -> Result<u64, DesktopBackendError> {
        let repo_path = self.resolve_repo_path(repo_id)?;
        let bundle: MemberInviteBundle = serde_json::from_str(invite_json)?;
        let _channels = self.channel_write.lock().await;
        let _write = self.task_label_write.lock().await;
        let feed = self.feed_for_path(&repo_path).await?;
        let before = load_repo_state(&repo_path)?;
        let name = project_names::projected(&before, &feed);
        let carried_invites =
            ng_core::invites::InviteLedger::from_feed(repo_id, &before.epochs, &feed)
                .carry_records();
        let carried_private_bundles = self
            .project_private_ledger(&before, &feed)
            .map(|ledger| ledger.carry_bundles())
            .unwrap_or_default();
        let labels: Vec<_> = TaskLabels::from_feed(&feed).labels().cloned().collect();
        let managed_channels: BTreeSet<_> = feed
            .iter()
            .filter_map(|item| {
                if let SocialEventKind::ChatChannels { channels, .. } = &item.payload.kind {
                    Some(channels.iter().map(|channel| channel.id.as_str()))
                } else {
                    None
                }
            })
            .flatten()
            .collect();
        let channels: Vec<_> = channel_catalog(&feed)
            .0
            .into_iter()
            .filter(|channel| managed_channels.contains(channel.id.as_str()))
            .flat_map(|channel| channel_details::changes(&channel))
            .collect();
        let epoch = if is_p2p(&repo_path)? {
            Box::pin(self.invite_p2p(&repo_path, &bundle, role)).await?
        } else {
            self.build_authenticated_client()
                .await?
                .invite_member(&repo_path, &bundle, role)
                .await?
        };
        if let Some((_, _, name)) = name {
            if before.current_policy()?.social_history == SocialHistoryPolicy::FromJoin
                && Box::pin(self.publish_project_name(&repo_path, epoch, 0, name))
                    .await
                    .is_err()
            {
                return Err(DesktopBackendError::InvalidArgument(
                    "project_name_carry_failed".into(),
                ));
            }
        }
        if !labels.is_empty()
            && Box::pin(self.publish_task_labels(&repo_path, 0, TaskLabelChange::Carry { labels }))
                .await
                .is_err()
        {
            return Err(DesktopBackendError::InvalidArgument(
                "Üye eklendi. Mevcut görev etiketleri paylaşılamadı.".into(),
            ));
        }
        if !channels.is_empty()
            && Box::pin(self.publish_chat_channels(&repo_path, 0, channels))
                .await
                .is_err()
        {
            return Err(DesktopBackendError::InvalidArgument(
                "Üye eklendi. Mevcut sohbet kanalları paylaşılamadı.".into(),
            ));
        }
        if Box::pin(self.carry_invite_ledger_if_needed(
            &repo_path,
            before.current_policy()?.social_history,
            carried_invites,
        ))
        .await
        .is_err()
        {
            return Err(DesktopBackendError::InvalidArgument(
                "Üye eklendi. Mevcut davet kayıtları paylaşılamadı.".into(),
            ));
        }
        if Box::pin(self.carry_private_channels_if_needed(
            &repo_path,
            before.current_policy()?.social_history,
            carried_private_bundles,
        ))
        .await
        .is_err()
        {
            return Err(DesktopBackendError::InvalidArgument(
                "Üye eklendi. Mevcut özel kanal paketleri paylaşılamadı.".into(),
            ));
        }
        Ok(epoch)
    }

    pub async fn list_task_labels(
        &self,
        repo_id: Uuid,
    ) -> Result<Vec<TaskLabelView>, DesktopBackendError> {
        let path = self.resolve_repo_path(repo_id)?;
        let feed = self.feed_for_path(&path).await?;
        let state = load_repo_state(&path)?;
        let epoch = state.current_epoch()?;
        let labels = TaskLabels::from_feed(&feed);
        let mut views: Vec<_> = labels
            .labels()
            .map(|label| TaskLabelView {
                id: label.id,
                name: label.name.clone(),
                member_hashes: label
                    .members
                    .iter()
                    .filter(|member| epoch.member_role(member).is_some())
                    .map(|member| hex_encode(member))
                    .collect(),
            })
            .collect();
        views.sort_by_cached_key(|label| label.name.to_lowercase());
        Ok(views)
    }

    pub async fn update_task_labels(
        &self,
        repo_id: Uuid,
        change: TaskLabelChange,
    ) -> Result<(), DesktopBackendError> {
        let _write = self.task_label_write.lock().await;
        let path = self.resolve_repo_path(repo_id)?;
        if !is_p2p(&path)? {
            self.fetch_repo(repo_id).await?;
        }
        let feed = self.feed_for_path(&path).await?;
        let state = load_repo_state(&path)?;
        let epoch = state.current_epoch()?;
        let self_hash = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        if epoch.member_role(&self_hash) != Some(Role::Admin) {
            return Err(CoreError::Sync(SyncError::Forbidden).into());
        }
        if let TaskLabelChange::Assign { member, .. } = &change {
            if epoch.member_role(member).is_none() {
                return Err(DesktopBackendError::InvalidArgument(
                    "Proje üyesi bulunamadı.".into(),
                ));
            }
        }
        let mut labels = TaskLabels::from_feed(&feed);
        let revision = labels.next_revision(epoch.epoch).ok_or_else(|| {
            DesktopBackendError::InvalidArgument("Görev etiketi güncellenemedi.".into())
        })?;
        if labels
            .apply(&change)
            .map_err(|reason| DesktopBackendError::InvalidArgument(reason.into()))?
        {
            self.publish_task_labels(&path, revision, change).await?;
        }
        Ok(())
    }

    async fn publish_task_labels(
        &self,
        path: &Path,
        revision: u64,
        change: TaskLabelChange,
    ) -> Result<(), DesktopBackendError> {
        if is_p2p(path)? {
            self.send_p2p_event(path, SocialEventKind::TaskLabels { revision, change })
                .await?;
        } else {
            self.build_authenticated_client()
                .await?
                .publish_task_labels(path, revision, change)
                .await?;
        }
        Ok(())
    }

    /// Assign a role using the same administrator and approval checks as membership changes.
    pub async fn transfer_admin(
        &self,
        id: Uuid,
        target: &str,
        expected: u64,
    ) -> Result<u64, DesktopBackendError> {
        let target = parse_hex_32(target)?;
        let _guard = self.channel_write.lock().await;
        let path = self.resolve_repo_path(id)?;
        if is_p2p(&path)? {
            return self.transfer_p2p_admin(&path, target, expected).await;
        }
        Ok(self
            .build_authenticated_client()
            .await?
            .transfer_admin(&path, target, expected)
            .await?)
    }

    pub async fn set_member_role(
        &self,
        repo_id: Uuid,
        pubkey_hash_hex: &str,
        role: Role,
    ) -> Result<u64, DesktopBackendError> {
        let target = parse_hex_32(pubkey_hash_hex)?;
        let path = self.resolve_repo_path(repo_id)?;
        if is_p2p(&path)? {
            return self.set_p2p_member_role(&path, target, role).await;
        }
        let client = self.build_authenticated_client().await?;
        Ok(client.set_member_role(&path, target, role).await?)
    }

    /// Revoke an active member by 64-character hex `pubkey_hash` and rotate epoch keys.
    pub async fn revoke_member(
        &self,
        repo_id: Uuid,
        pubkey_hash_hex: &str,
    ) -> Result<u64, DesktopBackendError> {
        let target_hash = parse_hex_32(pubkey_hash_hex)?;
        let repo_path = self.resolve_repo_path(repo_id)?;
        let epoch = if is_p2p(&repo_path)? {
            self.revoke_p2p(&repo_path, target_hash).await?
        } else {
            let client = self.build_authenticated_client().await?;
            client.revoke_member(&repo_path, target_hash).await?
        };
        let _lock = self.channel_write.lock().await;
        Box::pin(self.rotate_private_channels_after_removal(&repo_path, target_hash)).await?;
        Ok(epoch)
    }

    /// Generate a secret-free MCP client configuration snippet for Claude, Codex, Antigravity, or Generic.
    pub fn get_mcp_config(
        &self,
        client: McpClientKind,
        ng_binary_path: Option<&Path>,
    ) -> McpConfigView {
        let bin = ng_binary_path.unwrap_or_else(|| Path::new("ng"));
        generate_client_config(client, bin, Some(&self.data_dir)).into()
    }

    /// List per-agent MCP repository grants from `<data_dir>/mcp_policy.json`.
    pub fn list_mcp_grants(
        &self,
        agent_id: Option<&str>,
    ) -> Result<Vec<AgentPolicy>, DesktopBackendError> {
        Ok(McpPolicyStore::new(&self.data_dir).list_grants(agent_id)?)
    }

    /// Grant or update an MCP agent's tier on `repo_id`.
    pub fn set_mcp_grant(
        &self,
        agent_id: &str,
        repo_id: Uuid,
        tier: AgentTier,
    ) -> Result<(), DesktopBackendError> {
        Ok(McpPolicyStore::new(&self.data_dir).grant_repo(agent_id, repo_id, tier)?)
    }

    /// Revoke an MCP agent's access to `repo_id`.
    pub fn revoke_mcp_grant(
        &self,
        agent_id: &str,
        repo_id: Uuid,
    ) -> Result<bool, DesktopBackendError> {
        Ok(McpPolicyStore::new(&self.data_dir).revoke_repo(agent_id, repo_id)?)
    }

    /// Decrypt and verify all entries from `<data_dir>/mcp_audit.log`.
    pub fn read_mcp_audit(&self) -> Result<Vec<AuditEntry>, DesktopBackendError> {
        let device = self
            .vault
            .load_device_identity()?
            .ok_or(CoreError::IdentityNotInitialized)?;
        Ok(EncryptedAuditLog::from_device(&self.data_dir, &device).read_all()?)
    }

    fn identity_overview(&self) -> Result<Option<IdentityOverview>, DesktopBackendError> {
        let Some(root_public) = self.vault.load_root_public()? else {
            return Ok(None);
        };
        let pubkey_hash = hex_encode(&root_public.pubkey_hash());
        let short_fingerprint = pubkey_hash.chars().take(16).collect();
        let has_root_identity = self.vault.load_root_identity()?.is_some();
        Ok(Some(IdentityOverview {
            pubkey_hash,
            short_fingerprint,
            has_root_identity,
            pqc_suite: PQC_SUITE_LABEL.to_owned(),
        }))
    }

    async fn build_workspace_item(
        &self,
        repo_path: &Path,
        has_identity: bool,
    ) -> Result<WorkspaceItem, DesktopBackendError> {
        let info = self.build_offline_client().repo_info(repo_path)?;
        let has_uncommitted_changes = inspect_repo_status(repo_path)
            .map(|s| is_status_dirty(&s))
            .unwrap_or(false);
        let feed = if has_identity {
            self.feed_for_path(repo_path).await.unwrap_or_default()
        } else {
            Vec::new()
        };
        let channels = if has_identity {
            channel_catalog(&feed)
                .0
                .into_iter()
                .filter(|channel| !channel.archived)
                .map(|channel| channel.id)
                .collect()
        } else {
            default_channel_names()
        };
        let mut item = workspace_item_from_info(info, has_uncommitted_changes, channels);
        let state = load_repo_state(repo_path)?;
        if let Some((_, _, name)) = project_names::projected(&state, &feed) {
            item.repo_name = name.to_owned();
        }
        item.sync_mode = state.sync_mode;
        if item.sync_mode == ng_core::RepoSyncMode::P2p {
            item.epoch = state.current_epoch()?.epoch;
            item.manifest_seq = state
                .latest_manifest
                .as_ref()
                .map_or(0, |manifest| manifest.seq);
        }
        Ok(item)
    }

    fn resolve_repo_path(&self, repo_id: Uuid) -> Result<PathBuf, DesktopBackendError> {
        self.project_folder(repo_id)
    }

    fn build_client(
        &self,
        server_url: &str,
        allow_insecure_http: bool,
    ) -> Result<NetgroundClient<HttpWsTransport>, DesktopBackendError> {
        let transport =
            HttpWsTransport::try_new(server_url, allow_insecure_http).map_err(map_sync_url_err)?;
        Ok(NetgroundClient::new(
            transport,
            Arc::clone(&self.vault),
            Arc::clone(&self.approval_gate),
            &self.data_dir,
        ))
    }

    fn build_offline_client(&self) -> NetgroundClient<HttpWsTransport> {
        NetgroundClient::new(
            HttpWsTransport::new("http://127.0.0.1:0"),
            Arc::clone(&self.vault),
            Arc::clone(&self.approval_gate),
            &self.data_dir,
        )
    }

    async fn build_authenticated_client(
        &self,
    ) -> Result<NetgroundClient<HttpWsTransport>, DesktopBackendError> {
        let (server_url, allow_insecure_http) =
            load_server_config(&self.data_dir)?.ok_or(DesktopBackendError::MissingServerUrl)?;
        let client = self.build_client(&server_url, allow_insecure_http)?;
        client.authenticate().await?;
        Ok(client)
    }

    fn unwrap_vcs_keys_if_available(
        &self,
        epochs: &[EpochBundle],
    ) -> Result<HashMap<u64, VcsEpochKey>, DesktopBackendError> {
        let Some(device) = self.vault.load_device_identity()? else {
            return Ok(HashMap::new());
        };
        unwrap_all_vcs_keys_for_kem(epochs, &device.kem)
    }

    fn build_commit_proof(
        &self,
        repo_path: &Path,
        state: &LocalRepoState,
        current_epoch: u64,
        commit_summary: Option<&CommitSummary>,
        added: usize,
        removed: usize,
    ) -> Result<CryptoProofView, DesktopBackendError> {
        let commit_oid = commit_summary.map(|c| c.oid.clone());
        let timestamp_unix = commit_summary.map(|c| c.timestamp_unix);

        let Some(manifest) = state.latest_manifest.as_ref() else {
            return Ok(unsigned_proof_view(
                current_epoch,
                state.pin.manifest_seq,
                commit_oid,
                timestamp_unix,
                added,
                removed,
            ));
        };

        let payload = match self.verify_latest_manifest_live(state) {
            Ok(payload) => payload,
            Err(()) => {
                return Ok(CryptoProofView {
                    verified: false,
                    status_label: STATUS_VERIFY_FAILED.to_owned(),
                    signature_scheme: SIGNATURE_SCHEME_LABEL.to_owned(),
                    key_commitment_verified: false,
                    epoch: manifest.epoch,
                    manifest_seq: manifest.seq,
                    state_root_fingerprint: None,
                    author_pubkey_hash: None,
                    commit_oid,
                    timestamp_unix,
                    changed_lines_added: added,
                    changed_lines_removed: removed,
                });
            }
        };

        let covered_by_manifest = match commit_summary {
            Some(summary) => commit_reachable_from_refs(repo_path, &summary.oid, &payload.refs)?,
            None => true,
        };
        if !covered_by_manifest {
            return Ok(unsigned_proof_view(
                current_epoch,
                state.pin.manifest_seq,
                commit_oid,
                timestamp_unix,
                added,
                removed,
            ));
        }

        Ok(CryptoProofView {
            verified: true,
            status_label: STATUS_VERIFIED.to_owned(),
            signature_scheme: SIGNATURE_SCHEME_LABEL.to_owned(),
            key_commitment_verified: true,
            epoch: manifest.epoch,
            manifest_seq: manifest.seq,
            state_root_fingerprint: Some(manifest.state_root_fingerprint()),
            author_pubkey_hash: Some(hex_encode(&manifest.author_pubkey_hash)),
            commit_oid,
            timestamp_unix,
            changed_lines_added: added,
            changed_lines_removed: removed,
        })
    }

    fn verify_latest_manifest_live(&self, state: &LocalRepoState) -> Result<ManifestPayload, ()> {
        let manifest = state.latest_manifest.as_ref().ok_or(())?;
        if manifest.repo_id != state.repo_id
            || state.pin.manifest_seq != manifest.seq
            || state.pin.manifest_epoch != manifest.epoch
            || state.pin.manifest_hash != manifest.state_hash()
        {
            return Err(());
        }

        let author_epoch = state
            .epochs
            .iter()
            .find(|e| e.epoch == manifest.epoch)
            .ok_or(())?;
        let member = author_epoch
            .members
            .iter()
            .find(|m| m.user_pubkey_hash == manifest.author_pubkey_hash)
            .ok_or(())?;
        if !member.role.can_write() {
            return Err(());
        }

        let device = self.vault.load_device_identity().ok().flatten().ok_or(())?;
        let vcs_keys = unwrap_all_vcs_keys_for_kem(&state.epochs, &device.kem).map_err(|_| ())?;

        for vk in candidate_verifying_keys(member) {
            if let Ok(payload) = verify_and_decrypt_manifest(manifest, &vcs_keys, vk) {
                return Ok(payload);
            }
        }
        Err(())
    }
}

fn unwrap_all_vcs_keys_for_kem(
    epochs: &[EpochBundle],
    recipient_kem: &ng_crypto::HybridKemKeypair,
) -> Result<HashMap<u64, VcsEpochKey>, DesktopBackendError> {
    let latest = epochs
        .last()
        .ok_or_else(|| CoreError::Store("repository has no epoch bundles".to_owned()))?;
    let (vcs_latest, _soc_latest, vcs_hist, _soc_hist) =
        unwrap_epoch_keys_for_member(latest, recipient_kem)?;

    let mut vcs_keys = HashMap::new();
    vcs_keys.insert(vcs_latest.epoch, vcs_latest);
    for key in vcs_hist {
        vcs_keys.entry(key.epoch).or_insert(key);
    }

    for earlier in epochs[..epochs.len() - 1].iter().rev() {
        match unwrap_epoch_keys_for_member(earlier, recipient_kem) {
            Ok((vcs_k, _soc_k, earlier_vcs_hist, _earlier_soc_hist)) => {
                vcs_keys.entry(vcs_k.epoch).or_insert(vcs_k);
                for key in earlier_vcs_hist {
                    vcs_keys.entry(key.epoch).or_insert(key);
                }
            }
            Err(CryptoError::AuthenticationFailed) => break,
            Err(other) => return Err(DesktopBackendError::Crypto(other)),
        }
    }

    Ok(vcs_keys)
}

fn candidate_verifying_keys(member: &MemberEntry) -> impl Iterator<Item = &HybridVerifyingKey> {
    std::iter::once(&member.user_public.signing_vk)
        .chain(member.devices.iter().map(|d| &d.signing_vk))
}

fn unsigned_proof_view(
    epoch: u64,
    manifest_seq: u64,
    commit_oid: Option<String>,
    timestamp_unix: Option<i64>,
    changed_lines_added: usize,
    changed_lines_removed: usize,
) -> CryptoProofView {
    CryptoProofView {
        verified: false,
        status_label: STATUS_UNSIGNED_LOCAL.to_owned(),
        signature_scheme: SIGNATURE_SCHEME_LABEL.to_owned(),
        key_commitment_verified: false,
        epoch,
        manifest_seq,
        state_root_fingerprint: None,
        author_pubkey_hash: None,
        commit_oid,
        timestamp_unix,
        changed_lines_added,
        changed_lines_removed,
    }
}

fn resolve_commit_summary(
    repo_path: &Path,
    raw_oid: &str,
) -> Result<CommitSummary, DesktopBackendError> {
    let trimmed = raw_oid.trim();
    match resolve_short_commit_hash(repo_path, trimmed)? {
        ShortHashResolution::Unique(summary) => Ok(summary),
        ShortHashResolution::Ambiguous(candidates) => Err(DesktopBackendError::InvalidArgument(
            format!("ambiguous commit hash prefix '{trimmed}': {candidates:?}"),
        )),
        ShortHashResolution::NotFound => Err(DesktopBackendError::InvalidArgument(format!(
            "commit not found: '{trimmed}'"
        ))),
    }
}

fn compute_commit_line_delta(
    repo_path: &Path,
    summary: &CommitSummary,
) -> Result<(usize, usize), DesktopBackendError> {
    if let Some(parent_oid) = summary.parents.first() {
        let diff = compute_repo_diff(repo_path, Some(parent_oid), Some(&summary.oid))?;
        return Ok(count_diff_lines(&diff));
    }

    let files = list_tree_files(repo_path, Some(&summary.oid))?;
    let mut added = 0usize;
    for entry in files {
        if let Ok(content) = read_file_content(repo_path, &entry.path, Some(&summary.oid)) {
            if !content.is_binary {
                added = added.saturating_add(content.line_count);
            }
        }
    }
    Ok((added, 0))
}

fn count_diff_lines(diff: &str) -> (usize, usize) {
    let mut added = 0usize;
    let mut removed = 0usize;
    for line in diff.lines() {
        if line.starts_with('+') && !line.starts_with("+++ ") {
            added += 1;
        } else if line.starts_with('-') && !line.starts_with("--- ") {
            removed += 1;
        }
    }
    (added, removed)
}

fn commit_reachable_from_refs(
    repo_path: &Path,
    target_oid_hex: &str,
    refs_map: &BTreeMap<String, String>,
) -> Result<bool, DesktopBackendError> {
    let target_oid = ObjectId::from_hex(target_oid_hex.as_bytes()).map_err(|e| {
        DesktopBackendError::InvalidArgument(format!("invalid commit oid '{target_oid_hex}': {e}"))
    })?;
    let repo = gix::open(repo_path).map_err(|e| VcsError::Git(e.to_string()))?;

    let mut stack = Vec::new();
    for oid_hex in refs_map.values() {
        if let Ok(oid) = ObjectId::from_hex(oid_hex.as_bytes()) {
            stack.push(oid);
        }
    }

    let mut visited = HashSet::new();
    while let Some(oid) = stack.pop() {
        if oid == target_oid {
            return Ok(true);
        }
        if !visited.insert(oid) {
            continue;
        }
        let Ok(commit) = repo.find_commit(oid) else {
            continue;
        };
        let Ok(decoded) = commit.decode() else {
            continue;
        };
        for parent in decoded.parents() {
            if !visited.contains(&parent) {
                stack.push(parent);
            }
        }
    }

    Ok(false)
}

fn is_status_dirty(status: &RepoWorktreeStatus) -> bool {
    !status.modified.is_empty()
        || !status.added.is_empty()
        || !status.deleted.is_empty()
        || !status.untracked.is_empty()
}

fn protected_channel(id: &str) -> bool {
    matches!(id, "genel" | "sistem-olaylari")
}

/// Replay verified updates by signed epoch/revision with a stable tie-breaker across peers.
fn channel_catalog(items: &[ng_core::DecryptedFeedItem]) -> (Vec<ChannelInfo>, (u64, u64)) {
    let mut catalog: BTreeMap<String, ChannelInfo> = BTreeMap::new();
    let mut updates = BTreeMap::new();
    let mut named = BTreeSet::new();
    let mut last_archive = BTreeMap::new();
    let channel = |id: String| ChannelInfo {
        is_default: DEFAULT_CHANNELS.contains(&id.as_str()),
        name: id.clone(),
        details: ChannelDetails::default(),
        id,
        message_count: 0,
        resume: Conversation::default(),
        unread: 0,
        archived: false,
        is_private: false,
        channel_epoch: None,
        private_members: Vec::new(),
        private_history_policy: None,
        private_can_send: false,
    };
    for id in default_channel_names() {
        catalog.insert(id.clone(), channel(id));
    }
    for item in items {
        if ng_core::chat::is_control_note(&item.payload.kind) {
            continue;
        }
        let id = match &item.payload.kind {
            SocialEventKind::CommitPing { message, .. }
            | SocialEventKind::ChatNote { message, .. } => parse_channel_prefix(message).0,
            SocialEventKind::AttachmentMessage { channel_id, .. } => channel_id.clone(),
            SocialEventKind::ReviewComment { .. } => "genel".to_owned(),
            SocialEventKind::ChatChannels { revision, channels } => {
                updates.insert((item.epoch, *revision, item.event_hash), channels);
                continue;
            }
            _ => continue,
        };
        catalog
            .entry(id.clone())
            .or_insert_with(|| channel(id))
            .message_count += 1;
    }
    let mut version = (0, 0);
    for ((epoch, revision, _), changes) in updates {
        version = (epoch, revision);
        let extensions: BTreeMap<_, _> = changes
            .iter()
            .filter_map(|record| {
                channel_details::extension(record).map(|extra| (record.id.as_str(), extra))
            })
            .collect();
        for change in changes {
            let Ok(id) = normalize_channel_name(&change.id) else {
                continue;
            };
            if id != change.id || protected_channel(&id) {
                continue;
            }
            let name = match &change.name {
                Some(raw) => match normalize_channel_name(raw) {
                    Ok(name) if name == *raw => Some(name),
                    _ => continue,
                },
                None => None,
            };
            let entry = catalog.entry(id.clone()).or_insert_with(|| channel(id));
            // A later epoch's invitation snapshot fills missing metadata; it cannot
            // roll back history already available to existing members.
            if let Some(name) = name {
                if named.insert(entry.id.clone()) || revision != 0 {
                    if let Some((display, details)) = extensions.get(entry.id.as_str()) {
                        entry.name.clone_from(display);
                        entry.details.clone_from(details);
                    } else {
                        // Older peers can rename but cannot express a details reset.
                        entry.name = name;
                    }
                }
            }
            // Revision zero seeds a new member's view. A later invitation from
            // an older peer can still carry a pre-restore archive flag.
            if revision == 0 && last_archive.contains_key(&entry.id) {
                continue;
            }
            if change.archived {
                entry.archived = true;
                last_archive.insert(entry.id.clone(), version);
            } else if revision != 0
                && change.name.is_none()
                && last_archive.get(&entry.id).is_some_and(|v| *v < version)
            {
                // A rename also carries false. Only a nameless delta is a restore.
                // Concurrent archive wins regardless of the event hash order.
                entry.archived = false;
            }
        }
    }
    let mut channels: Vec<_> = DEFAULT_CHANNELS
        .iter()
        .filter_map(|id| catalog.remove(*id))
        .collect();
    let mut extras: Vec<_> = catalog.into_values().collect();
    extras.sort_by(|a, b| {
        (&a.details.category, a.details.position, &a.name, &a.id).cmp(&(
            &b.details.category,
            b.details.position,
            &b.name,
            &b.id,
        ))
    });
    channels.extend(extras);
    (channels, version)
}

fn default_channel_names() -> Vec<String> {
    DEFAULT_CHANNELS.iter().map(|s| (*s).to_owned()).collect()
}

fn workspace_item_from_info(
    info: RepoInfo,
    has_uncommitted_changes: bool,
    channels: Vec<String>,
) -> WorkspaceItem {
    WorkspaceItem {
        repo_id: info.repo_id,
        repo_name: info.repo_name,
        local_path: info.local_path,
        epoch: info.epoch,
        manifest_seq: info.manifest_seq,
        social_seq: info.social_seq,
        state_root_fingerprint: info.state_root_fingerprint,
        strict_human_presence: info.policy.strict_human_presence,
        social_history_policy: format_social_policy(info.policy.social_history).to_owned(),
        code_history_policy: format_code_policy(info.policy.code_history).to_owned(),
        has_uncommitted_changes,
        sync_mode: ng_core::RepoSyncMode::Server,
        channels,
    }
}

fn fetch_view_from_summary(summary: ng_core::FetchSummary) -> FetchView {
    FetchView {
        repo_id: summary.repo_id,
        epoch: summary.epoch,
        manifest_seq: summary.manifest_seq,
        new_social_events: summary.new_social_events,
        remote_refs: Vec::new(),
        warnings: Vec::new(),
        state_root_fingerprint: summary.state_root_fingerprint,
    }
}

fn pull_view_from_summary(summary: ng_core::PullSummary) -> PullView {
    PullView {
        fetch: fetch_view_from_summary(summary.fetch),
        checked_out_ref: summary.checked_out_ref,
        checked_out_commit: summary.checked_out_commit,
    }
}

fn snapshot_view_from_record(
    repo_id: Uuid,
    record: SnapshotRecord,
    vcs_keys: &HashMap<u64, VcsEpochKey>,
) -> SnapshotView {
    let label = vcs_keys
        .get(&record.label_encrypted.aad.epoch)
        .and_then(|key| {
            let expected_aad = AadContext {
                protocol_version: PROTOCOL_VERSION,
                repo_id,
                epoch: key.epoch,
                object_type: ObjectType::RepoManifest,
            };
            let enc_key = Zeroizing::new(key.manifest_enc_key());
            let plaintext = open_envelope(&enc_key, &expected_aad, &record.label_encrypted).ok()?;
            String::from_utf8(plaintext).ok()
        });
    SnapshotView {
        snapshot_id: record.snapshot_id,
        manifest_seq: record.manifest_seq,
        created_at_unix: record.created_at_unix,
        label,
    }
}

fn format_social_policy(policy: SocialHistoryPolicy) -> &'static str {
    match policy {
        SocialHistoryPolicy::Full => "full",
        SocialHistoryPolicy::FromJoin => "from-join",
    }
}

fn format_code_policy(policy: CodeHistoryPolicy) -> &'static str {
    match policy {
        CodeHistoryPolicy::Full => "full",
        CodeHistoryPolicy::FreshBaseline => "fresh-baseline",
    }
}

fn normalize_channel_name(raw: &str) -> Result<String, DesktopBackendError> {
    let trimmed = raw.trim();
    let stripped = trimmed.strip_prefix('#').unwrap_or(trimmed);
    let normalized = stripped.to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > MAX_CHANNEL_NAME_LEN {
        return Err(DesktopBackendError::InvalidArgument(format!(
            "invalid channel name '{raw}': length must be 1..={MAX_CHANNEL_NAME_LEN}"
        )));
    }
    if !normalized
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(DesktopBackendError::InvalidArgument(format!(
            "invalid channel name '{raw}': allowed characters are ASCII letters, digits, '-', '_'"
        )));
    }
    Ok(normalized)
}

fn parse_channel_prefix(text: &str) -> (String, String) {
    if let Some(rest) = text.strip_prefix("[#") {
        if let Some((raw_channel, body)) = rest.split_once("] ") {
            if let Ok(channel) = normalize_channel_name(raw_channel) {
                return (channel, body.to_owned());
            }
        }
    }
    ("genel".to_owned(), text.to_owned())
}

fn validate_review_commit_oid(raw: &str) -> Result<String, DesktopBackendError> {
    if !(MIN_REVIEW_OID_LEN..=MAX_REVIEW_OID_LEN).contains(&raw.len())
        || !raw.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(DesktopBackendError::InvalidArgument(format!(
            "invalid commit_oid '{raw}': expected {MIN_REVIEW_OID_LEN}..={MAX_REVIEW_OID_LEN} ASCII hex characters"
        )));
    }
    Ok(raw.to_ascii_lowercase())
}

fn validate_review_file_path(raw: &str) -> Result<String, DesktopBackendError> {
    if raw.is_empty() {
        return Err(DesktopBackendError::InvalidArgument(
            "review file_path must not be empty".to_owned(),
        ));
    }
    if raw.starts_with('/') || raw.contains('\\') || raw.chars().any(|c| c.is_control()) {
        return Err(DesktopBackendError::InvalidArgument(format!(
            "invalid review file_path '{raw}'"
        )));
    }
    for segment in raw.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." || segment.contains(':') {
            return Err(DesktopBackendError::InvalidArgument(format!(
                "invalid review file_path '{raw}'"
            )));
        }
        let lower = segment.to_ascii_lowercase();
        if lower == ".git" || lower == ".netground" {
            return Err(DesktopBackendError::InvalidArgument(format!(
                "review file_path cannot reference internal directory '{segment}'"
            )));
        }
    }
    Ok(raw.to_owned())
}

fn extract_short_commit_candidates(text: &str) -> Vec<String> {
    let bytes = text.as_bytes();
    let mut candidates = Vec::new();
    let mut seen_prefixes = HashSet::new();
    let mut idx = 0usize;

    while idx < bytes.len() && candidates.len() < MAX_INLINE_COMMIT_LOOKUPS {
        if bytes[idx] != b'#' {
            idx += 1;
            continue;
        }
        let valid_prev = idx == 0
            || !(bytes[idx - 1].is_ascii_alphanumeric()
                || bytes[idx - 1] == b'_'
                || bytes[idx - 1] == b'#');
        let start = idx + 1;
        let mut end = start;
        while end < bytes.len() && bytes[end].is_ascii_hexdigit() {
            end += 1;
        }
        let hex_len = end - start;
        let valid_next =
            end == bytes.len() || !(bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_');

        if valid_prev
            && valid_next
            && (MIN_INLINE_HASH_LEN..=MAX_INLINE_HASH_LEN).contains(&hex_len)
        {
            if let Some(token) = text.get(start..end) {
                let prefix = token.to_ascii_lowercase();
                if seen_prefixes.insert(prefix.clone()) {
                    candidates.push(prefix);
                }
            }
        }
        idx = end.max(start);
    }

    candidates
}

fn extract_short_commit_refs(repo_path: &Path, text: &str) -> Vec<CommitSummary> {
    let mut out = Vec::new();
    let mut seen_oids = HashSet::new();
    for prefix in extract_short_commit_candidates(text) {
        if out.len() >= MAX_INLINE_COMMIT_REFS {
            break;
        }
        if let Ok(ShortHashResolution::Unique(summary)) =
            resolve_short_commit_hash(repo_path, &prefix)
        {
            if seen_oids.insert(summary.oid.clone()) {
                out.push(summary);
            }
        }
    }
    out
}

/// Read and validate `(server_url, allow_insecure_http)` from `<data_dir>/config.json`.
///
/// Returns `None` if `config.json` is absent, malformed, omits `server_url`, or fails
/// [`ng_sync::validate_server_url`] (including non-loopback `http://` without explicit opt-in).
pub fn read_server_config(data_dir: &Path) -> Option<(String, bool)> {
    load_server_config(data_dir).ok().flatten()
}

fn resolve_server_url_for_write(
    data_dir: &Path,
    server_url: &str,
) -> Result<(String, bool), DesktopBackendError> {
    let existing_opt_in = match load_server_config(data_dir).ok().flatten() {
        Some((saved_url, true)) if validate_server_url(&saved_url, false).is_err() => {
            Some(saved_url)
        }
        _ => None,
    };
    let allow_for_target = existing_opt_in.as_deref().is_some_and(|saved_url| {
        validate_server_url(server_url, true).is_ok_and(|candidate| candidate == saved_url)
    });
    let normalized = normalize_server_url(server_url, allow_for_target)?;
    let persist_allow = allow_for_target && validate_server_url(&normalized, false).is_err();
    Ok((normalized, persist_allow))
}

fn write_server_config_checked(
    data_dir: &Path,
    normalized_url: &str,
    allow_insecure_http: bool,
) -> Result<(), DesktopBackendError> {
    let persist_allow = allow_insecure_http && validate_server_url(normalized_url, false).is_err();
    let payload = if persist_allow {
        serde_json::json!({
            "server_url": normalized_url,
            "allow_insecure_http": true,
        })
    } else {
        serde_json::json!({ "server_url": normalized_url })
    };
    let bytes = serde_json::to_vec_pretty(&payload)?;
    write_file_atomic(&data_dir.join(CONFIG_FILE_NAME), &bytes, false)
}

fn load_server_config(data_dir: &Path) -> Result<Option<(String, bool)>, DesktopBackendError> {
    let path = data_dir.join(CONFIG_FILE_NAME);
    if !path.exists() {
        return Ok(None);
    }
    let bytes = std::fs::read(&path)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)?;
    let Some(raw) = value.get("server_url").and_then(serde_json::Value::as_str) else {
        return Ok(None);
    };
    let allow_insecure_http = value
        .get("allow_insecure_http")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let normalized = normalize_server_url(raw, allow_insecure_http)?;
    Ok(Some((normalized, allow_insecure_http)))
}

fn map_sync_url_err(err: SyncError) -> DesktopBackendError {
    match err {
        SyncError::InvalidUrl(msg) => DesktopBackendError::InvalidServerUrl(msg),
        other => DesktopBackendError::InvalidServerUrl(other.to_string()),
    }
}

fn normalize_server_url(
    raw: &str,
    allow_insecure_http: bool,
) -> Result<String, DesktopBackendError> {
    validate_server_url(raw, allow_insecure_http).map_err(map_sync_url_err)
}

fn parse_hex_32(raw: &str) -> Result<[u8; 32], DesktopBackendError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DesktopBackendError::InvalidArgument(
            "expected 64-character hex pubkey hash".to_owned(),
        ));
    }
    let mut out = [0u8; 32];
    let (chunks, _) = trimmed.as_bytes().as_chunks::<2>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let pair = std::str::from_utf8(chunk)
            .map_err(|_| DesktopBackendError::InvalidArgument("invalid hex encoding".to_owned()))?;
        out[idx] = u8::from_str_radix(pair, 16)
            .map_err(|_| DesktopBackendError::InvalidArgument("invalid hex encoding".to_owned()))?;
    }
    Ok(out)
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn write_file_atomic(
    path: &Path,
    bytes: &[u8],
    #[allow(unused_variables)] restrict_mode: bool,
) -> Result<(), DesktopBackendError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ng-desktop-file");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));

    let write_res = (|| -> Result<(), DesktopBackendError> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if restrict_mode {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn channel_catalog_resolves_concurrent_details_and_legacy_rename() {
        let update = |key, revision, id: &str, name: &str, position| {
            let mut channel = channel_catalog(&[]).0.remove(0);
            channel.id = id.into();
            channel.name = name.into();
            channel.details = ChannelDetails {
                topic: "İstek".into(),
                category: "Ekip".into(),
                position,
            };
            let mut channels = channel_details::changes(&channel);
            if revision == 2 {
                channels.truncate(1);
            } // legacy peer
            ng_core::DecryptedFeedItem {
                seq: key as u64,
                epoch: 1,
                event_hash: [key; 32],
                author_pubkey_hash: [1; 32],
                payload: ng_social::SocialEventPayload {
                    author_display_hint: "Ece".into(),
                    created_at_unix: 0,
                    kind: SocialEventKind::ChatChannels { revision, channels },
                },
            }
        };
        let mut feed = vec![
            update(1, 1, "alpha", "İlk", 1),
            update(2, 1, "alpha", "Son", 5),
            update(3, 1, "beta", "Zeta", 2),
            update(4, 0, "alpha", "Eski", 8),
        ];
        let expected = channel_catalog(&feed);
        feed.reverse();
        assert_eq!(channel_catalog(&feed), expected);
        let extras = &expected.0[DEFAULT_CHANNELS.len()..];
        assert_eq!(extras[0].id, "beta");
        assert_eq!(extras[1].name, "Son");
        feed.push(update(5, 2, "alpha", "legacy", 0));
        let changed = channel_catalog(&feed)
            .0
            .into_iter()
            .find(|c| c.id == "alpha")
            .unwrap();
        assert_eq!(changed.name, "legacy");
        assert_eq!(changed.details, extras[1].details);
    }

    #[test]
    fn channel_catalog_restore_is_explicit_and_order_independent() {
        let change =
            |epoch, revision, key, name: Option<&str>, archived| ng_core::DecryptedFeedItem {
                seq: key as u64,
                epoch,
                event_hash: [key; 32],
                author_pubkey_hash: [1; 32],
                payload: ng_social::SocialEventPayload {
                    author_display_hint: "Ece".into(),
                    created_at_unix: 0,
                    kind: SocialEventKind::ChatChannels {
                        revision,
                        channels: vec![ng_social::ChatChannelChange {
                            id: "tasarim".into(),
                            name: name.map(str::to_owned),
                            archived,
                        }],
                    },
                },
            };
        let channel = |items: &[_]| {
            channel_catalog(items)
                .0
                .into_iter()
                .find(|ch| ch.id == "tasarim")
                .unwrap()
        };
        let mut items = vec![
            change(1, 1, 1, Some("ekip"), false),
            change(1, 2, 2, None, true),
            change(1, 3, 3, Some("yeni-ad"), false),
            change(2, 0, 4, Some("ekip"), false),
        ];
        assert!(channel(&items).archived);
        items.push(change(2, 1, 6, None, false));
        items.push(change(3, 0, 7, Some("ekip"), true));
        items.reverse();
        assert!(!channel(&items).archived);
        assert_eq!(channel(&items).name, "yeni-ad");
        // With no earlier history a joiner must still honor the snapshot.
        assert!(channel(&items[..1]).archived);
        items.push(change(2, 1, 5, None, true));
        assert!(channel(&items).archived);
        items.reverse();
        assert!(channel(&items).archived);
    }

    #[test]
    fn extract_short_commit_candidates_deduplicates_and_caps_lookups() {
        let repeated = "#abcdef #ABCDEF #abcdef foo#123456 ##987654 #abcde #abcdefg #123456";
        assert_eq!(
            extract_short_commit_candidates(repeated),
            vec!["abcdef", "123456"]
        );

        let many: String = (0..30)
            .map(|i| format!("#{i:06x}"))
            .collect::<Vec<_>>()
            .join(" ");
        let candidates = extract_short_commit_candidates(&many);
        assert_eq!(candidates.len(), MAX_INLINE_COMMIT_LOOKUPS);
        assert_eq!(candidates[0], "000000");
        assert_eq!(candidates[MAX_INLINE_COMMIT_LOOKUPS - 1], "00000f");
    }

    #[test]
    fn validate_review_inputs_rejects_invalid_oid_and_paths() {
        assert_eq!(validate_review_commit_oid("AbCd1234").unwrap(), "abcd1234");
        for bad_oid in ["", "abc", "zzzz", "a1b2c3\n", &"a".repeat(41)] {
            assert!(
                validate_review_commit_oid(bad_oid).is_err(),
                "expected invalid oid error for {bad_oid:?}"
            );
        }

        assert_eq!(
            validate_review_file_path("src/main.rs").unwrap(),
            "src/main.rs"
        );
        for bad_path in [
            "",
            "/etc/passwd",
            "src\\main.rs",
            "../secret.rs",
            "src/../main.rs",
            "./main.rs",
            "src//main.rs",
            "src/main.rs/",
            ".git/config",
            ".GIT/HEAD",
            ".netground/repo.bin",
            "src/a\0b.rs",
            "src/a\nb.rs",
            "C:/foo.rs",
        ] {
            assert!(
                validate_review_file_path(bad_path).is_err(),
                "expected invalid path error for {bad_path:?}"
            );
        }
    }
}
