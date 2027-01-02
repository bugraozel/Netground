//! Core Netground client orchestrator, vault, approval gates, local store, and cold backups.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use ng_crypto::{
    create_initial_epoch, format_safety_number, rotate_epoch, seal_envelope, AadContext,
    CodeHistoryPolicy, CryptoError, DeviceIdentity, DevicePublicBundle, EpochBundle, MemberEntry,
    ObjectType, RecoveryKit, RepoPolicy, Role, SocialEpochKey, SocialHistoryPolicy,
    UserPublicBundle, UserRootIdentity, VcsEpochKey, PROTOCOL_VERSION,
};
use ng_social::{
    create_signed_event, ReviewStatus, SocialError, SocialEventKind, SocialEventPayload,
};
use ng_sync::{SnapshotRecord, SyncError, SyncTransport};
use ng_vcs::{
    checkout_ref_safely, commit_is_ancestor, create_signed_manifest, decrypt_and_join_pack,
    export_fresh_baseline_bundle, export_git_objects_bundle, export_git_objects_bundle_for_refs,
    import_git_objects_bundle, split_and_encrypt_pack, EncryptedBlobChunk, ManifestPayload,
    PackRecord, SafeCheckoutOptions, VcsError,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

pub mod approval;
pub mod backup;
pub mod chat;
pub mod invites;
pub mod member_profiles;
pub mod private_channels;
pub mod store;
pub mod task_labels;
pub mod vault;

pub use approval::{
    enforce_strict_mode, AllowAllGate, ApprovalAction, DenyAllGate, HumanApprovalGate,
};
pub use backup::{
    parse_and_verify_cold_backup, restore_cold_backup, BackupSummary, ColdBackupArchive,
    RestoredRepoSummary, COLD_BACKUP_MAGIC, COLD_BACKUP_SIG_DOMAIN,
};
use store::verify_epoch_chain;
pub use store::{
    load_or_create_p2p_node_seed, load_repo_state, repo_state_path, save_repo_state,
    LocalRepoState, LocalStore, RepoRegistryEntry, RepoSyncMode,
};
pub use vault::{MemoryVault, OsKeyringVault, SecretVault};

pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Conservative upload batch size limit keeping `postcard` payloads safely below `ng-server`'s 32 MiB cap.
const MAX_UPLOAD_BATCH_BYTES: usize = 28 * 1024 * 1024;
/// Conservative upload chunk count limit safely below `ng-server`'s 1,024-blob request cap.
const MAX_UPLOAD_BATCH_COUNT: usize = 1000;
/// Worst-case `24 * (1 MiB + 1 KiB) ~= 24.02 MiB`, strictly below `ng-server`'s 32 MiB download cap.
const MAX_DOWNLOAD_BATCH_COUNT: usize = 24;
const FRESH_BASELINE_COMMIT_MSG: &str = "Fresh baseline snapshot";

/// Errors returned by `ng-core` orchestration, vault, approval, store, and cold backup operations.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("vcs error: {0}")]
    Vcs(#[from] VcsError),
    #[error("social error: {0}")]
    Social(#[from] SocialError),
    #[error("sync error: {0}")]
    Sync(#[from] SyncError),
    #[error("vault error: {0}")]
    Vault(String),
    #[error("vault operation unsupported: {0}")]
    VaultUnsupported(String),
    #[error("store error: {0}")]
    Store(String),
    #[error("identity not initialized")]
    IdentityNotInitialized,
    #[error("root identity not available in vault")]
    RootIdentityUnavailable,
    #[error("repository not tracked: {0}")]
    RepoNotTracked(String),
    #[error("approval denied")]
    ApprovalDenied,
    #[error("backup integrity failed: {0}")]
    BackupIntegrityFailed(String),
    #[error("not authorized in backup")]
    NotAuthorizedInBackup,
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Preserve member identities and devices when assigning a role.
pub fn members_with_role(
    epoch: &EpochBundle,
    target: [u8; 32],
    role: Role,
) -> Result<Vec<MemberEntry>, CoreError> {
    let mut members = epoch.members.clone();
    let member = members
        .iter_mut()
        .find(|member| member.user_pubkey_hash == target)
        .ok_or_else(|| CoreError::InvalidArgument("Üye artık projede etkin değil.".into()))?;
    member.role = role;
    if members.iter().all(|member| member.role != Role::Admin) {
        return Err(CoreError::InvalidArgument(
            "Projede en az bir yönetici kalmalı.".into(),
        ));
    }
    Ok(members)
}

/// An explicit handoff promotes the selected active member and demotes the
/// signer in the same transition. A stale confirmation is never reused.
pub fn members_after_handoff(
    epoch: &EpochBundle,
    expected: u64,
    signer: [u8; 32],
    target: [u8; 32],
) -> Result<Vec<MemberEntry>, CoreError> {
    if epoch.epoch != expected
        || signer == target
        || epoch.member_role(&signer) != Some(Role::Admin)
        || matches!(epoch.member_role(&target), None | Some(Role::Admin))
    {
        return Err(CoreError::InvalidArgument(
            "project_membership_changed".into(),
        ));
    }
    let mut updated = members_with_role(epoch, target, Role::Admin)?;
    for member in &mut updated {
        if member.user_pubkey_hash == signer {
            member.role = Role::Member;
        }
    }
    Ok(updated)
}

#[derive(Clone, Copy)]
enum AccessChange {
    Role(Role),
    Revoke(Option<[u8; 32]>),
    Handoff(u64),
}

/// Public identity metadata returned after initializing a local Netground identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityBundle {
    pub user_public: UserPublicBundle,
    pub device_public: DevicePublicBundle,
    pub pubkey_hash: [u8; 32],
}

/// Out-of-band public invite bundle exchanged between teammates for `invite` and `verify`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberInviteBundle {
    pub user_public: UserPublicBundle,
    pub device_public: DevicePublicBundle,
}

impl MemberInviteBundle {
    pub fn pubkey_hash(&self) -> [u8; 32] {
        self.user_public.pubkey_hash()
    }

    pub fn to_member_entry(&self, role: Role) -> MemberEntry {
        MemberEntry {
            user_pubkey_hash: self.user_public.pubkey_hash(),
            role,
            user_public: self.user_public.clone(),
            devices: vec![self.device_public.clone()],
        }
    }
}

/// Partial policy update applied on top of freshly synced remote epoch policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RepoPolicyPatch {
    pub social_history: Option<SocialHistoryPolicy>,
    pub code_history: Option<CodeHistoryPolicy>,
    pub strict_human_presence: Option<bool>,
}

impl RepoPolicyPatch {
    pub fn is_empty(&self) -> bool {
        self.social_history.is_none()
            && self.code_history.is_none()
            && self.strict_human_presence.is_none()
    }

    pub fn apply(&self, mut base: RepoPolicy) -> RepoPolicy {
        if let Some(social) = self.social_history {
            base.social_history = social;
        }
        if let Some(code) = self.code_history {
            base.code_history = code;
        }
        if let Some(strict) = self.strict_human_presence {
            base.strict_human_presence = strict;
        }
        base
    }
}

/// Local summary metadata for a tracked repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoInfo {
    pub repo_id: Uuid,
    pub repo_name: String,
    pub local_path: PathBuf,
    pub epoch: u64,
    pub manifest_seq: u64,
    pub social_seq: u64,
    pub state_root_fingerprint: Option<String>,
    pub policy: RepoPolicy,
}

/// Receipt returned after a successful encrypted push (and optional commit ping).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushReceipt {
    pub repo_id: Uuid,
    pub epoch: u64,
    pub manifest_seq: u64,
    pub state_root_fingerprint: String,
    pub uploaded_chunks: usize,
    pub ping_seq: Option<u64>,
}

/// Summary returned after fetching and verifying remote epochs, manifest, packs, and social feed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FetchSummary {
    pub repo_id: Uuid,
    pub epoch: u64,
    pub manifest_seq: Option<u64>,
    pub new_social_events: usize,
    pub state_root_fingerprint: Option<String>,
}

/// Summary returned after cloning or pulling a repository into the local working tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PullSummary {
    pub fetch: FetchSummary,
    pub checked_out_ref: Option<String>,
    pub checked_out_commit: Option<String>,
}

/// Verified, decrypted team social feed item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedFeedItem {
    pub seq: u64,
    pub epoch: u64,
    pub event_hash: [u8; 32],
    pub author_pubkey_hash: [u8; 32],
    pub payload: SocialEventPayload,
}

/// A verified visibility decision for one signed message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ChatVisibility {
    pub epoch: u64,
    pub generation: u64,
    event_hash: [u8; 32],
    pub hidden: bool,
}

/// Resolve concurrent changes in the same order on each device.
pub fn chat_visibility(items: &[DecryptedFeedItem]) -> HashMap<[u8; 32], ChatVisibility> {
    let mut visibility = HashMap::new();
    for item in items {
        if let SocialEventKind::ChatVisibility {
            target,
            generation,
            hidden,
        } = &item.payload.kind
        {
            let change = ChatVisibility {
                epoch: item.epoch,
                generation: *generation,
                event_hash: item.event_hash,
                hidden: *hidden,
            };
            let current = visibility.entry(*target).or_insert(change);
            *current = (*current).max(change);
        }
    }
    visibility
}

/// Generate a fresh root + device identity and persist keys locally in `vault` and `state_dir`
/// without requiring any network server (for offline/P2P workflows).
pub fn init_identity_local(
    vault: &Arc<dyn SecretVault>,
    state_dir: &Path,
) -> Result<(IdentityBundle, UserRootIdentity), CoreError> {
    let root = UserRootIdentity::generate();
    let device = DeviceIdentity::generate();
    let store = LocalStore::new(state_dir);
    let bundle = persist_identity_locally(vault.as_ref(), &store, &root, &device)?;
    Ok((bundle, root))
}

fn persist_identity_locally(
    vault: &dyn SecretVault,
    store: &LocalStore,
    root: &UserRootIdentity,
    device: &DeviceIdentity,
) -> Result<IdentityBundle, CoreError> {
    let pubkey_hash = root.pubkey_hash();
    let user_public = root.public_bundle();
    let device_public = device.public_bundle();

    vault.store_device_identity(device)?;
    vault.store_root_public(&user_public)?;
    match vault.store_root_identity(root) {
        Ok(()) | Err(CoreError::VaultUnsupported(_)) => {}
        Err(err) => return Err(err),
    }
    store.save_identity_public(&MemberInviteBundle {
        user_public: user_public.clone(),
        device_public: device_public.clone(),
    })?;

    Ok(IdentityBundle {
        user_public,
        device_public,
        pubkey_hash,
    })
}

/// High-level Netground client orchestrating `ng-crypto`, `ng-vcs`, `ng-social`, and `ng-sync`.
pub struct NetgroundClient<T: SyncTransport> {
    transport: T,
    vault: Arc<dyn SecretVault>,
    approval_gate: Arc<dyn HumanApprovalGate>,
    store: LocalStore,
}

impl<T: SyncTransport> NetgroundClient<T> {
    pub fn new(
        transport: T,
        vault: Arc<dyn SecretVault>,
        approval_gate: Arc<dyn HumanApprovalGate>,
        state_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            transport,
            vault,
            approval_gate,
            store: LocalStore::new(state_dir),
        }
    }

    pub fn transport(&self) -> &T {
        &self.transport
    }

    pub fn state_dir(&self) -> &Path {
        self.store.base_dir()
    }

    /// Generate a fresh root + device identity, register the device verifying key under
    /// `root.pubkey_hash()`, authenticate, and persist keys in the vault and public store.
    pub async fn init_identity(
        &self,
        invite_code: Option<&str>,
    ) -> Result<(IdentityBundle, UserRootIdentity), CoreError> {
        let root = UserRootIdentity::generate();
        let device = DeviceIdentity::generate();
        let pubkey_hash = root.pubkey_hash();

        self.transport
            .register_identity(pubkey_hash, device.signing.verifying_key(), invite_code)
            .await?;
        self.transport
            .authenticate(pubkey_hash, &device.signing)
            .await?;

        let bundle = persist_identity_locally(self.vault.as_ref(), &self.store, &root, &device)?;
        Ok((bundle, root))
    }

    /// Authenticate this device against the configured `SyncTransport` using its stored keys.
    pub async fn authenticate(&self) -> Result<String, CoreError> {
        let (root_public, device) = self.load_identity_keys()?;
        let token = self
            .transport
            .authenticate(root_public.pubkey_hash(), &device.signing)
            .await?;
        Ok(token)
    }

    /// Seal the vault-stored [`UserRootIdentity`] into an Argon2id-encrypted Recovery Kit.
    pub fn export_recovery_kit(&self, passphrase: &str) -> Result<Vec<u8>, CoreError> {
        let root = self
            .vault
            .load_root_identity()?
            .ok_or(CoreError::RootIdentityUnavailable)?;
        self.export_recovery_kit_with_root(&root, passphrase)
    }

    /// Seal an explicit [`UserRootIdentity`] into an Argon2id-encrypted Recovery Kit.
    pub fn export_recovery_kit_with_root(
        &self,
        root: &UserRootIdentity,
        passphrase: &str,
    ) -> Result<Vec<u8>, CoreError> {
        Ok(RecoveryKit::seal(root, passphrase)?)
    }

    /// Export this user's public invite bundle (`UserPublicBundle` + `DevicePublicBundle`).
    pub fn export_member_invite_bundle(&self) -> Result<MemberInviteBundle, CoreError> {
        if let Some(bundle) = self.store.load_identity_public()? {
            return Ok(bundle);
        }
        let (user_public, device) = self.load_identity_keys()?;
        Ok(MemberInviteBundle {
            user_public,
            device_public: device.public_bundle(),
        })
    }

    /// Compute the symmetric 12-group safety number against another user's public bundle.
    pub fn verify_safety_number(&self, other: &UserPublicBundle) -> Result<String, CoreError> {
        let local = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?;
        Ok(format_safety_number(&local, other))
    }

    /// Initialize a new encrypted Netground repository at `path` and create epoch 0 on the server.
    pub async fn init_repo(
        &self,
        path: &Path,
        repo_name: &str,
        policy: RepoPolicy,
    ) -> Result<RepoInfo, CoreError> {
        let root = self
            .vault
            .load_root_identity()?
            .ok_or(CoreError::RootIdentityUnavailable)?;
        self.init_repo_with_root(path, repo_name, policy, &root)
            .await
    }

    /// Initialize a new encrypted repository using an explicitly provided [`UserRootIdentity`].
    pub async fn init_repo_with_root(
        &self,
        path: &Path,
        repo_name: &str,
        policy: RepoPolicy,
        admin_root: &UserRootIdentity,
    ) -> Result<RepoInfo, CoreError> {
        check_server_destination(path)?;
        let device = self
            .vault
            .load_device_identity()?
            .ok_or(CoreError::IdentityNotInitialized)?;

        if !path.join(".git").exists() && !path.join("HEAD").exists() {
            import_git_objects_bundle(path, &[], &BTreeMap::new())?;
        }

        let repo_id = Uuid::new_v4();
        let (e0, _vcs0, _soc0) = create_initial_epoch(repo_id, admin_root, &device, policy)?;
        self.transport.create_repo(&e0).await?;

        let state = LocalRepoState::new(repo_id, repo_name.to_owned(), vec![e0]);
        save_repo_state(path, &state)?;
        self.store.register_repo(RepoRegistryEntry {
            repo_id,
            repo_name: repo_name.to_owned(),
            local_path: path.to_path_buf(),
            sync_mode: RepoSyncMode::Server,
        })?;

        repo_info_from_state(path, &state)
    }

    /// Invite a teammate into the repository, rotating epoch keys according to `RepoPolicy`.
    pub async fn invite_member(
        &self,
        path: &Path,
        invite: &MemberInviteBundle,
        role: Role,
    ) -> Result<u64, CoreError> {
        if role == Role::Moderator {
            self.require_chat_moderation(load_server_state(path)?.repo_id)
                .await?;
        }
        let mut state = load_server_state(path)?;
        let cached_policy = state.current_policy()?;
        let invite_hash = invite.pubkey_hash();
        enforce_strict_mode(
            &cached_policy,
            self.approval_gate.as_ref(),
            ApprovalAction::AdminEpochChange {
                repo_name: state.repo_name.clone(),
                summary: format!("invite member {} as {role:?}", short_hex(&invite_hash)),
            },
        )
        .await?;

        let (root_public, device) = self.load_identity_keys()?;
        self.sync_epochs(&mut state).await?;
        let synced_policy = state.current_policy()?;
        if !cached_policy.strict_human_presence && synced_policy.strict_human_presence {
            enforce_strict_mode(
                &synced_policy,
                self.approval_gate.as_ref(),
                ApprovalAction::AdminEpochChange {
                    repo_name: state.repo_name.clone(),
                    summary: format!("invite member {} as {role:?}", short_hex(&invite_hash)),
                },
            )
            .await?;
        }

        let prev_epoch = state.current_epoch()?.clone();
        if prev_epoch
            .members
            .iter()
            .any(|m| m.user_pubkey_hash == invite_hash)
        {
            return Err(CoreError::InvalidArgument(
                "member is already active in this repository".into(),
            ));
        }

        let grant_social_history_to: Vec<[u8; 32]> = prev_epoch
            .members
            .iter()
            .map(|m| m.user_pubkey_hash)
            .collect();
        let mut new_members = prev_epoch.members.clone();
        new_members.push(invite.to_member_entry(role));

        let next_epoch = self
            .rotate_and_push_epoch(
                path,
                &mut state,
                &prev_epoch,
                new_members,
                prev_epoch.policy,
                &grant_social_history_to,
                &device,
                &root_public,
            )
            .await?;
        Ok(next_epoch)
    }

    /// Revoke an active member and rotate both `VCS_REK` and `SOCIAL_REK` epoch keys.
    pub async fn revoke_member(
        &self,
        path: &Path,
        target_pubkey_hash: [u8; 32],
    ) -> Result<u64, CoreError> {
        self.change_member_access(path, target_pubkey_hash, AccessChange::Revoke(None))
            .await
    }

    /// Change an active member's role using the existing signed membership transition.
    pub async fn set_member_role(
        &self,
        path: &Path,
        target_pubkey_hash: [u8; 32],
        role: Role,
    ) -> Result<u64, CoreError> {
        if role == Role::Moderator {
            self.require_chat_moderation(load_server_state(path)?.repo_id)
                .await?;
        }
        self.change_member_access(path, target_pubkey_hash, AccessChange::Role(role))
            .await
    }

    /// Reject a stale, previously verified leave request after syncing epochs.
    pub async fn revoke_at_transition(
        &self,
        path: &Path,
        target: [u8; 32],
        expected: [u8; 32],
    ) -> Result<u64, CoreError> {
        self.change_member_access(path, target, AccessChange::Revoke(Some(expected)))
            .await
    }

    pub async fn transfer_admin(
        &self,
        path: &Path,
        target: [u8; 32],
        expected: u64,
    ) -> Result<u64, CoreError> {
        self.change_member_access(path, target, AccessChange::Handoff(expected))
            .await
    }

    async fn change_member_access(
        &self,
        path: &Path,
        target_pubkey_hash: [u8; 32],
        change: AccessChange,
    ) -> Result<u64, CoreError> {
        let mut state = load_server_state(path)?;
        let cached_policy = state.current_policy()?;
        let summary = match change {
            AccessChange::Handoff(_) => format!(
                "transfer administration to {} and become Member",
                short_hex(&target_pubkey_hash)
            ),
            AccessChange::Role(role) => format!(
                "change member {} to {role:?}",
                short_hex(&target_pubkey_hash)
            ),
            AccessChange::Revoke(_) => format!("revoke member {}", short_hex(&target_pubkey_hash)),
        };
        enforce_strict_mode(
            &cached_policy,
            self.approval_gate.as_ref(),
            ApprovalAction::AdminEpochChange {
                repo_name: state.repo_name.clone(),
                summary: summary.clone(),
            },
        )
        .await?;

        let (root_public, device) = self.load_identity_keys()?;
        self.sync_epochs(&mut state).await?;
        let synced_policy = state.current_policy()?;
        if !cached_policy.strict_human_presence && synced_policy.strict_human_presence {
            enforce_strict_mode(
                &synced_policy,
                self.approval_gate.as_ref(),
                ApprovalAction::AdminEpochChange {
                    repo_name: state.repo_name.clone(),
                    summary,
                },
            )
            .await?;
        }

        let prev_epoch = state.current_epoch()?.clone();
        let new_members = match change {
            AccessChange::Handoff(expected) => members_after_handoff(
                &prev_epoch,
                expected,
                root_public.pubkey_hash(),
                target_pubkey_hash,
            )?,
            AccessChange::Role(role) => {
                if prev_epoch.member_role(&root_public.pubkey_hash()) != Some(Role::Admin) {
                    return Err(CoreError::InvalidArgument(
                        "Yalnızca yöneticiler rol değiştirebilir.".into(),
                    ));
                }
                if prev_epoch.member_role(&target_pubkey_hash) == Some(role) {
                    return Ok(prev_epoch.epoch);
                }
                members_with_role(&prev_epoch, target_pubkey_hash, role)?
            }
            AccessChange::Revoke(expected) => {
                if expected.is_some_and(|hash| hash != prev_epoch.transition_hash())
                    || prev_epoch.member_role(&root_public.pubkey_hash()) != Some(Role::Admin)
                    || target_pubkey_hash == root_public.pubkey_hash()
                {
                    return Err(CoreError::InvalidArgument(
                        "project_membership_changed".into(),
                    ));
                }
                if prev_epoch.member_role(&target_pubkey_hash).is_none() {
                    return Err(CoreError::InvalidArgument(
                        "target member is not active in this repository".into(),
                    ));
                }
                prev_epoch
                    .members
                    .iter()
                    .filter(|m| m.user_pubkey_hash != target_pubkey_hash)
                    .cloned()
                    .collect()
            }
        };

        let grant_social_history_to: Vec<[u8; 32]> =
            new_members.iter().map(|m| m.user_pubkey_hash).collect();

        let next_epoch = self
            .rotate_and_push_epoch(
                path,
                &mut state,
                &prev_epoch,
                new_members,
                prev_epoch.policy,
                &grant_social_history_to,
                &device,
                &root_public,
            )
            .await?;
        Ok(next_epoch)
    }

    /// Rotate to a new epoch applying `new_policy` (requires approval if current policy is strict).
    pub async fn update_repo_policy(
        &self,
        path: &Path,
        new_policy: RepoPolicy,
    ) -> Result<u64, CoreError> {
        let patch = RepoPolicyPatch {
            social_history: Some(new_policy.social_history),
            code_history: Some(new_policy.code_history),
            strict_human_presence: Some(new_policy.strict_human_presence),
        };
        let (epoch, _applied) = self.update_repo_policy_patch(path, patch).await?;
        Ok(epoch)
    }

    /// Sync remote epochs FIRST, apply only the explicitly provided fields of `patch` onto the
    /// freshly synced policy, enforce strict mode if active, and push the next epoch.
    pub async fn update_repo_policy_patch(
        &self,
        path: &Path,
        patch: RepoPolicyPatch,
    ) -> Result<(u64, RepoPolicy), CoreError> {
        let mut state = load_server_state(path)?;
        let cached_policy = state.current_policy()?;
        enforce_strict_mode(
            &cached_policy,
            self.approval_gate.as_ref(),
            ApprovalAction::AdminEpochChange {
                repo_name: state.repo_name.clone(),
                summary: format!("update repo policy ({patch:?})"),
            },
        )
        .await?;

        let (root_public, device) = self.load_identity_keys()?;
        self.sync_epochs(&mut state).await?;
        let synced_policy = state.current_policy()?;
        let new_policy = patch.apply(synced_policy);
        if !cached_policy.strict_human_presence && synced_policy.strict_human_presence {
            enforce_strict_mode(
                &synced_policy,
                self.approval_gate.as_ref(),
                ApprovalAction::AdminEpochChange {
                    repo_name: state.repo_name.clone(),
                    summary: format!("update repo policy to {new_policy:?}"),
                },
            )
            .await?;
        }

        let prev_epoch = state.current_epoch()?.clone();
        let new_members = prev_epoch.members.clone();
        let grant_social_history_to: Vec<[u8; 32]> =
            new_members.iter().map(|m| m.user_pubkey_hash).collect();

        let next_epoch = self
            .rotate_and_push_epoch(
                path,
                &mut state,
                &prev_epoch,
                new_members,
                new_policy,
                &grant_social_history_to,
                &device,
                &root_public,
            )
            .await?;
        Ok((next_epoch, new_policy))
    }

    /// Clone a repository by `repo_id` into `dest_path`, verifying all epochs, manifest, packs, and feed.
    pub async fn clone_repo(
        &self,
        repo_id: Uuid,
        dest_path: &Path,
    ) -> Result<PullSummary, CoreError> {
        check_server_destination(dest_path)?;
        let (_root_public, device) = self.load_identity_keys()?;
        let epochs = self.transport.fetch_epochs(repo_id, 0).await?;
        verify_epoch_chain(repo_id, &[], &epochs)?;
        // Fail before touching dest_path if this device is not an active member.
        let _ = backup::unwrap_all_epoch_keys_for_kem(&epochs, &device.kem)?;

        if !dest_path.join(".git").exists() && !dest_path.join("HEAD").exists() {
            import_git_objects_bundle(dest_path, &[], &BTreeMap::new())?;
        }

        let mut state = LocalRepoState::new(repo_id, repo_id.to_string(), epochs);
        let (fetch, remote_refs) = self.fetch_into_state(dest_path, &mut state).await?;
        let (checked_out_ref, checked_out_commit) = if let Some(ref refs_map) = remote_refs {
            if let Some(target_ref) = backup::select_default_checkout_ref(refs_map) {
                if let Some(branch) = target_ref.strip_prefix("refs/remotes/netground/") {
                    backup::point_unborn_head_to_branch(dest_path, branch)?;
                }
                let outcome = checkout_ref_safely(
                    dest_path,
                    &target_ref,
                    SafeCheckoutOptions {
                        require_fast_forward: false,
                        allow_unborn_head: true,
                    },
                )?;
                backup::setup_local_branch_refs_and_head(dest_path, refs_map)?;
                (Some(target_ref), Some(outcome.new_head))
            } else {
                backup::setup_local_branch_refs_and_head(dest_path, refs_map)?;
                (None, None)
            }
        } else {
            (None, None)
        };
        let summary = PullSummary {
            fetch,
            checked_out_ref,
            checked_out_commit,
        };
        save_repo_state(dest_path, &state)?;
        self.store.register_repo(RepoRegistryEntry {
            repo_id,
            repo_name: state.repo_name.clone(),
            local_path: dest_path.to_path_buf(),
            sync_mode: RepoSyncMode::Server,
        })?;
        Ok(summary)
    }

    /// Verify write membership against synced remote epochs and obtain `HumanApprovalGate`
    /// approval (when `strict_human_presence` is enabled locally or remotely) before creating
    /// a local commit.
    ///
    /// Returns `Ok(Some(epoch))` if strict approval succeeded for that epoch so
    /// [`Self::push_after_preflight`] can avoid prompting the user twice for the same epoch,
    /// or `Ok(None)` when strict mode is disabled. Does not mutate local repository state on disk.
    pub async fn preflight_push(
        &self,
        path: &Path,
        ping_message: Option<&str>,
    ) -> Result<Option<u64>, CoreError> {
        self.preflight_write(path, |repo_name| ApprovalAction::Push {
            repo_name,
            message: ping_message.map(str::to_owned),
        })
        .await
    }

    /// Check membership and strict approval before recording changes locally.
    pub async fn preflight_local_save(&self, path: &Path) -> Result<(), CoreError> {
        self.preflight_write(path, |repo_name| ApprovalAction::SaveLocal { repo_name })
            .await?;
        Ok(())
    }

    async fn preflight_write(
        &self,
        path: &Path,
        action: impl FnOnce(String) -> ApprovalAction + Send,
    ) -> Result<Option<u64>, CoreError> {
        let state = load_server_state(path)?;
        let cached_policy = state.current_policy()?;
        let (root_public, _device) = self.load_identity_keys()?;

        let mut candidate = state.clone();
        self.sync_epochs(&mut candidate).await?;
        let synced_epoch_bundle = candidate.current_epoch()?;
        let synced_epoch = synced_epoch_bundle.epoch;
        let synced_policy = synced_epoch_bundle.policy;

        let self_hash = root_public.pubkey_hash();
        let can_write = synced_epoch_bundle
            .members
            .iter()
            .find(|m| m.user_pubkey_hash == self_hash)
            .is_some_and(|m| m.role.can_write());
        if !can_write {
            return Err(CoreError::Sync(SyncError::Forbidden));
        }

        if cached_policy.strict_human_presence || synced_policy.strict_human_presence {
            let effective_policy = RepoPolicy {
                strict_human_presence: true,
                ..synced_policy
            };
            enforce_strict_mode(
                &effective_policy,
                self.approval_gate.as_ref(),
                action(state.repo_name),
            )
            .await?;
            return Ok(Some(synced_epoch));
        }

        Ok(None)
    }

    /// Encrypt, hybrid-PQC sign, upload new Git object chunks, CAS-push manifest, and optionally
    /// append a `"knk güncelledim"` [`SocialEventKind::CommitPing`].
    pub async fn push(
        &self,
        path: &Path,
        ping_message: Option<String>,
    ) -> Result<PushReceipt, CoreError> {
        self.push_inner(path, ping_message, None).await
    }

    /// Variant of [`Self::push`] used after [`Self::preflight_push`] succeeded.
    ///
    /// If the synced remote epoch rotated to a different epoch or strict approval was not obtained
    /// for the current epoch, `HumanApprovalGate` is still enforced before uploading.
    pub async fn push_after_preflight(
        &self,
        path: &Path,
        ping_message: Option<String>,
        preapproved_epoch: Option<u64>,
    ) -> Result<PushReceipt, CoreError> {
        self.push_inner(path, ping_message, preapproved_epoch).await
    }

    async fn push_inner(
        &self,
        path: &Path,
        ping_message: Option<String>,
        preapproved_epoch: Option<u64>,
    ) -> Result<PushReceipt, CoreError> {
        let mut state = load_server_state(path)?;
        let cached_policy = state.current_policy()?;
        let cached_epoch = state.current_epoch()?.epoch;
        let cached_already_approved = preapproved_epoch == Some(cached_epoch);
        if !cached_already_approved {
            enforce_strict_mode(
                &cached_policy,
                self.approval_gate.as_ref(),
                ApprovalAction::Push {
                    repo_name: state.repo_name.clone(),
                    message: ping_message.clone(),
                },
            )
            .await?;
        }

        let (root_public, device) = self.load_identity_keys()?;
        self.sync_epochs(&mut state).await?;
        let current_epoch_bundle = state.current_epoch()?;
        let current_epoch = current_epoch_bundle.epoch;
        let synced_policy = current_epoch_bundle.policy;
        let self_hash = root_public.pubkey_hash();
        let can_write = current_epoch_bundle
            .members
            .iter()
            .find(|m| m.user_pubkey_hash == self_hash)
            .is_some_and(|m| m.role.can_write());
        if !can_write {
            return Err(CoreError::Sync(SyncError::Forbidden));
        }

        let need_synced_approval = synced_policy.strict_human_presence
            && preapproved_epoch != Some(current_epoch)
            && (cached_already_approved || !cached_policy.strict_human_presence);
        if need_synced_approval {
            enforce_strict_mode(
                &synced_policy,
                self.approval_gate.as_ref(),
                ApprovalAction::Push {
                    repo_name: state.repo_name.clone(),
                    message: ping_message.clone(),
                },
            )
            .await?;
        }
        let (vcs_keys, social_keys) =
            backup::unwrap_all_epoch_keys_for_kem(&state.epochs, &device.kem)?;
        let current_vcs_key = vcs_keys
            .get(&current_epoch)
            .ok_or(VcsError::MissingEpochKey(current_epoch))?;

        let fresh_baseline_rollover = synced_policy.code_history
            == CodeHistoryPolicy::FreshBaseline
            && state
                .latest_manifest
                .as_ref()
                .is_some_and(|m| m.epoch < current_epoch);

        let (prev_refs, mut cumulative_packs) = match &state.latest_manifest {
            Some(prev_m) => {
                let prev_epoch_bundle = find_epoch(&state.epochs, prev_m.epoch)?;
                match backup::verify_and_decrypt_manifest_for_epoch(
                    prev_m,
                    &vcs_keys,
                    prev_epoch_bundle,
                ) {
                    Ok(payload) => (Some(payload.refs), payload.pack_manifest),
                    Err(CoreError::Vcs(VcsError::MissingEpochKey(_))) => (None, Vec::new()),
                    Err(err) => return Err(err),
                }
            }
            None => (None, Vec::new()),
        };

        let has_remote_heads = prev_refs
            .as_ref()
            .is_some_and(|refs| refs.keys().any(|k| k.starts_with("refs/heads/")));

        let (use_fresh_baseline_export, bundle, refs_map, exported_oids) =
            if fresh_baseline_rollover
                || (synced_policy.code_history == CodeHistoryPolicy::FreshBaseline
                    && !has_remote_heads)
            {
                cumulative_packs.clear();
                let branch_ref = baseline_branch_ref(path, prev_refs.as_ref())?;
                let (bundle, refs_map, exported_oids) =
                    export_fresh_baseline_bundle(path, &branch_ref, FRESH_BASELINE_COMMIT_MSG)?;
                ensure_fresh_baseline_safe(path, prev_refs.as_ref(), &branch_ref, &refs_map)?;
                (true, bundle, refs_map, exported_oids)
            } else if synced_policy.code_history == CodeHistoryPolicy::FreshBaseline {
                let remote_refs = prev_refs.as_ref().expect("has_remote_heads implies Some");
                if all_remote_heads_in_local_ancestry(path, remote_refs)? {
                    let allowed_refs: Vec<String> = remote_refs
                        .keys()
                        .filter(|k| k.starts_with("refs/heads/"))
                        .cloned()
                        .collect();
                    let (bundle, refs_map, exported_oids) =
                        export_git_objects_bundle_for_refs(path, &state.known_oids, &allowed_refs)?;
                    (false, bundle, refs_map, exported_oids)
                } else {
                    let branch_ref = baseline_branch_ref(path, Some(remote_refs))?;
                    let (orphan_bundle, orphan_refs, orphan_oids) =
                        export_fresh_baseline_bundle(path, &branch_ref, FRESH_BASELINE_COMMIT_MSG)?;
                    if prev_refs.as_ref() == Some(&orphan_refs) {
                        cumulative_packs.clear();
                        (true, orphan_bundle, orphan_refs, orphan_oids)
                    } else {
                        return Err(fresh_baseline_non_fast_forward(
                            path,
                            remote_refs,
                            &branch_ref,
                            &orphan_refs,
                        )?);
                    }
                }
            } else {
                let (bundle, refs_map, exported_oids) =
                    export_git_objects_bundle(path, &state.known_oids)?;
                (false, bundle, refs_map, exported_oids)
            };
        if refs_map.is_empty() && prev_refs.as_ref().is_some_and(|r| !r.is_empty()) {
            return Err(CoreError::InvalidArgument(
                "refusing to overwrite non-empty remote refs with empty local refs".into(),
            ));
        }

        let mut uploaded_chunks = 0usize;
        let need_manifest_push = fresh_baseline_rollover
            || (!use_fresh_baseline_export && !bundle.is_empty())
            || prev_refs.as_ref() != Some(&refs_map)
            || state.latest_manifest.is_none();

        let (manifest_seq, state_root_fingerprint) = if need_manifest_push {
            if !bundle.is_empty() {
                let (chunk_ids, chunks) =
                    split_and_encrypt_pack(state.repo_id, current_vcs_key, &bundle)?;
                upload_blobs_batched(&self.transport, state.repo_id, &chunks).await?;
                uploaded_chunks = chunks.len();
                let pack_id = *blake3::hash(&bundle).as_bytes();
                cumulative_packs.push(PackRecord {
                    pack_id,
                    epoch: current_vcs_key.epoch,
                    chunk_ids,
                });
            }

            let expected_seq = state.pin.manifest_seq;
            let next_seq = expected_seq
                .checked_add(1)
                .ok_or_else(|| CoreError::Store("manifest sequence overflow".into()))?;
            let prev_state_hash =
                if state.pin.manifest_seq == 0 && state.pin.manifest_hash == [0u8; 32] {
                    None
                } else {
                    Some(state.pin.manifest_hash)
                };

            let manifest = create_signed_manifest(
                state.repo_id,
                current_vcs_key,
                next_seq,
                prev_state_hash,
                &ManifestPayload {
                    repo_name: state.repo_name.clone(),
                    refs: refs_map.clone(),
                    pack_manifest: cumulative_packs,
                },
                &device.signing,
                root_public.pubkey_hash(),
            )?;
            self.transport
                .push_manifest_cas(expected_seq, &manifest)
                .await?;
            state.pin.verify_and_advance_manifest(&manifest)?;
            let fp = manifest.state_root_fingerprint();
            state.latest_manifest = Some(manifest);
            if use_fresh_baseline_export {
                state.known_oids = exported_oids;
            } else {
                state.known_oids.extend(exported_oids);
            }
            // Persist committed manifest before attempting optional ping sync/push.
            save_repo_state(path, &state)?;
            (next_seq, fp)
        } else {
            let m = state
                .latest_manifest
                .as_ref()
                .expect("checked latest_manifest is Some");
            (m.seq, m.state_root_fingerprint())
        };

        let ping_seq = if let Some(msg) = ping_message {
            self.sync_social_events(&mut state, &social_keys).await?;
            let commit_oid = refs_map
                .get("refs/heads/main")
                .or_else(|| refs_map.get("refs/heads/master"))
                .or_else(|| refs_map.values().next())
                .cloned()
                .unwrap_or_else(|| "0".repeat(40));
            let current_social_key = social_keys.get(&current_epoch).ok_or_else(|| {
                CoreError::Store(format!("missing social key for epoch {current_epoch}"))
            })?;
            let seq = self
                .push_social_event_unchecked(
                    &mut state,
                    current_social_key,
                    SocialEventKind::CommitPing {
                        message: msg,
                        commit_oid,
                        changed_files_count: 0,
                        mentions: Vec::new(),
                    },
                    &device,
                    &root_public,
                )
                .await?;
            Some(seq)
        } else {
            None
        };

        save_repo_state(path, &state)?;
        Ok(PushReceipt {
            repo_id: state.repo_id,
            epoch: current_epoch,
            manifest_seq,
            state_root_fingerprint,
            uploaded_chunks,
            ping_seq,
        })
    }

    /// Fetch and cryptographically verify remote epochs, latest manifest, object packs, and social feed.
    pub async fn fetch(&self, path: &Path) -> Result<FetchSummary, CoreError> {
        let mut state = load_server_state(path)?;
        let (summary, _refs) = self.fetch_into_state(path, &mut state).await?;
        save_repo_state(path, &state)?;
        Ok(summary)
    }

    /// Fetch remote updates and check out the default remote branch into the local working tree.
    pub async fn pull(&self, path: &Path) -> Result<PullSummary, CoreError> {
        let mut state = load_server_state(path)?;
        let (summary, _refs) = self.pull_into_state(path, &mut state).await?;
        save_repo_state(path, &state)?;
        Ok(summary)
    }

    /// Send an encrypted `"knk güncelledim"` commit ping or chat note to the repository social feed.
    pub async fn send_ping(
        &self,
        path: &Path,
        message: &str,
        commit_oid: Option<String>,
    ) -> Result<u64, CoreError> {
        let preview: String = message.chars().take(80).collect();
        let kind = match commit_oid {
            Some(oid) => SocialEventKind::CommitPing {
                message: message.to_owned(),
                commit_oid: oid,
                changed_files_count: 0,
                mentions: Vec::new(),
            },
            None => SocialEventKind::ChatNote {
                message: message.to_owned(),
                mentions: Vec::new(),
            },
        };
        self.send_social_event(path, kind, preview).await
    }

    /// Send an encrypted chat note (including channel-prefixed team messages) to the social feed.
    pub async fn send_chat_note(&self, path: &Path, message: &str) -> Result<u64, CoreError> {
        self.send_tagged_chat_note(path, message, Vec::new()).await
    }

    /// The metadata is signed and encrypted together with the original chat payload.
    pub async fn send_tagged_chat_note(
        &self,
        path: &Path,
        message: &str,
        mentions: Vec<String>,
    ) -> Result<u64, CoreError> {
        let preview: String = message.chars().take(80).collect();
        let kind = SocialEventKind::ChatNote {
            message: message.to_owned(),
            mentions,
        };
        self.send_social_event(path, kind, preview).await
    }

    /// Send an encrypted line-scoped code review comment to the repository social feed.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_review_comment(
        &self,
        path: &Path,
        commit_oid: String,
        file_path: String,
        start_line: u32,
        end_line: u32,
        body: String,
        status: ReviewStatus,
    ) -> Result<u64, CoreError> {
        let preview: String = format!("{file_path}:{start_line}-{end_line} {body}")
            .chars()
            .take(80)
            .collect();
        let kind = SocialEventKind::ReviewComment {
            commit_oid,
            file_path,
            start_line,
            end_line,
            body,
            status,
        };
        self.send_social_event(path, kind, preview).await
    }

    async fn require_chat_moderation(&self, repo_id: Uuid) -> Result<(), CoreError> {
        if !self.transport.supports_chat_moderation(repo_id).await? {
            return Err(CoreError::Sync(SyncError::Protocol(
                "Sohbet moderasyonu için Netground sunucusunu güncelleyin.".into(),
            )));
        }
        Ok(())
    }

    pub async fn publish_chat_visibility(
        &self,
        path: &Path,
        target: [u8; 32],
        generation: u64,
        hidden: bool,
    ) -> Result<u64, CoreError> {
        let kind = SocialEventKind::ChatVisibility {
            target,
            generation,
            hidden,
        };
        let preview = if hidden {
            "Sohbet mesajını gizle"
        } else {
            "Sohbet mesajını geri aç"
        };
        self.send_social_event(path, kind, preview.into()).await
    }

    pub async fn publish_task_labels(
        &self,
        path: &Path,
        revision: u64,
        change: ng_social::TaskLabelChange,
    ) -> Result<u64, CoreError> {
        let kind = SocialEventKind::TaskLabels { revision, change };
        self.send_social_event(path, kind, "Proje görev etiketlerini güncelle".into())
            .await
    }

    pub async fn publish_chat_channels(
        &self,
        path: &Path,
        revision: u64,
        channels: Vec<ng_social::ChatChannelChange>,
    ) -> Result<u64, CoreError> {
        self.send_social_event(
            path,
            SocialEventKind::ChatChannels { revision, channels },
            "Sohbet kanallarını yönet".into(),
        )
        .await
    }

    pub async fn publish_invite_lifecycle(
        &self,
        path: &Path,
        change: ng_social::InviteLedgerChange,
    ) -> Result<u64, CoreError> {
        let preview = match &change {
            ng_social::InviteLedgerChange::Issue { .. } => "Süreli davet oluştur",
            ng_social::InviteLedgerChange::Revoke { .. } => "Süreli daveti iptal et",
            ng_social::InviteLedgerChange::Consume { .. } => "Davet kullanımını kaydet",
            ng_social::InviteLedgerChange::Carry { .. } => "Davet kayıtlarını aktar",
        };
        self.send_social_event(
            path,
            SocialEventKind::InviteLifecycle { change },
            preview.into(),
        )
        .await
    }

    pub async fn publish_private_channel_epoch(
        &self,
        path: &Path,
        bundle: ng_crypto::ChannelEpochBundle,
    ) -> Result<u64, CoreError> {
        self.send_social_event(
            path,
            SocialEventKind::PrivateChannelEpoch {
                bundle: Box::new(bundle),
            },
            "Özel kanal anahtarlarını güncelle".into(),
        )
        .await
    }

    pub async fn publish_private_channel_message(
        &self,
        path: &Path,
        channel_id: String,
        channel_epoch: u64,
        sealed: ng_crypto::EncryptedEnvelope,
    ) -> Result<u64, CoreError> {
        self.send_social_event(
            path,
            SocialEventKind::PrivateChannelMessage {
                channel_id,
                channel_epoch,
                sealed,
            },
            "Özel kanal mesajı gönder".into(),
        )
        .await
    }

    pub async fn publish_private_channel_carry(
        &self,
        path: &Path,
        bundles: Vec<ng_crypto::ChannelEpochBundle>,
    ) -> Result<u64, CoreError> {
        self.send_social_event(
            path,
            SocialEventKind::PrivateChannelCarry { bundles },
            "Özel kanal paketlerini aktar".into(),
        )
        .await
    }

    pub async fn upload_attachment_chunks(
        &self,
        path: &Path,
        chunks: &[EncryptedBlobChunk],
    ) -> Result<(), CoreError> {
        let state = load_server_state(path)?;
        upload_blobs_batched(&self.transport, state.repo_id, chunks).await
    }

    pub async fn download_attachment_chunks(
        &self,
        path: &Path,
        blob_ids: &[[u8; 32]],
    ) -> Result<Vec<EncryptedBlobChunk>, CoreError> {
        let state = load_server_state(path)?;
        download_blobs_batched(&self.transport, state.repo_id, blob_ids).await
    }

    pub async fn publish_attachment_message(
        &self,
        path: &Path,
        channel_id: String,
        caption: String,
        attachments: Vec<ng_crypto::AttachmentMeta>,
    ) -> Result<u64, CoreError> {
        self.send_social_event(
            path,
            SocialEventKind::AttachmentMessage {
                channel_id,
                caption,
                attachments,
            },
            "Şifreli dosya eki gönder".into(),
        )
        .await
    }

    pub async fn publish_private_channel_attachment(
        &self,
        path: &Path,
        channel_id: String,
        channel_epoch: u64,
        sealed: ng_crypto::EncryptedEnvelope,
    ) -> Result<u64, CoreError> {
        self.send_social_event(
            path,
            SocialEventKind::PrivateChannelAttachment {
                channel_id,
                channel_epoch,
                sealed,
            },
            "Özel kanala şifreli dosya eki gönder".into(),
        )
        .await
    }

    pub async fn publish_profile_avatar(
        &self,
        path: &Path,
        avatar: Option<ng_crypto::ProfileAvatarMeta>,
    ) -> Result<u64, CoreError> {
        self.send_social_event(
            path,
            SocialEventKind::ProfileAvatar { avatar },
            "Profil avatarını güncelle".into(),
        )
        .await
    }

    async fn send_social_event(
        &self,
        path: &Path,
        kind: SocialEventKind,
        preview: String,
    ) -> Result<u64, CoreError> {
        let mut state = load_server_state(path)?;
        let cached_policy = state.current_policy()?;
        enforce_strict_mode(
            &cached_policy,
            self.approval_gate.as_ref(),
            ApprovalAction::SendPing {
                repo_name: state.repo_name.clone(),
                preview: preview.clone(),
            },
        )
        .await?;

        let (root_public, device) = self.load_identity_keys()?;
        self.sync_epochs(&mut state).await?;
        let synced_policy = state.current_policy()?;
        if !cached_policy.strict_human_presence && synced_policy.strict_human_presence {
            enforce_strict_mode(
                &synced_policy,
                self.approval_gate.as_ref(),
                ApprovalAction::SendPing {
                    repo_name: state.repo_name.clone(),
                    preview,
                },
            )
            .await?;
        }
        let current_epoch_bundle = state.current_epoch()?;
        let self_hash = root_public.pubkey_hash();
        let can_post = current_epoch_bundle
            .members
            .iter()
            .find(|m| m.user_pubkey_hash == self_hash)
            .is_some_and(|m| ng_social::role_allows_event(m.role, kind.object_type()));
        if !can_post {
            return Err(CoreError::Sync(SyncError::Forbidden));
        }
        if matches!(
            kind,
            SocialEventKind::ChatVisibility { .. } | SocialEventKind::TaskLabels { .. }
        ) {
            self.require_chat_moderation(state.repo_id).await?;
        }
        if matches!(kind, SocialEventKind::ChatChannels { .. })
            && !self.transport.supports_chat_channels(state.repo_id).await?
        {
            return Err(CoreError::Sync(SyncError::Protocol(
                "Kanal yönetimi için Netground sunucusunu güncelleyin.".into(),
            )));
        }
        let (_vcs_keys, social_keys) =
            backup::unwrap_all_epoch_keys_for_kem(&state.epochs, &device.kem)?;
        self.sync_social_events(&mut state, &social_keys).await?;

        let current_epoch = state.current_epoch()?.epoch;
        let current_social_key = social_keys.get(&current_epoch).ok_or_else(|| {
            CoreError::Store(format!("missing social key for epoch {current_epoch}"))
        })?;
        let seq = self
            .push_social_event_unchecked(
                &mut state,
                current_social_key,
                kind,
                &device,
                &root_public,
            )
            .await?;
        save_repo_state(path, &state)?;
        Ok(seq)
    }

    /// Verify and decrypt locally cached social events, skipping pre-join `FromJoin` epochs.
    pub async fn read_feed(&self, path: &Path) -> Result<Vec<DecryptedFeedItem>, CoreError> {
        let state = load_repo_state(path)?;
        let (_root_public, device) = self.load_identity_keys()?;
        let (_vcs_keys, social_keys) =
            backup::unwrap_all_epoch_keys_for_kem(&state.epochs, &device.kem)?;

        let mut items = Vec::new();
        let mut expected_prev_hash: Option<[u8; 32]> = None;
        let mut last_social_epoch: Option<u64> = None;
        let mut last_social_seq: u64 = 0;
        for event in &state.social_events {
            if let Some(prev_epoch) = last_social_epoch {
                if event.epoch < prev_epoch {
                    return Err(CoreError::Sync(SyncError::RollbackDetected {
                        pinned_seq: last_social_seq,
                        received_seq: event.seq,
                    }));
                }
            }
            let author_epoch = find_epoch(&state.epochs, event.epoch)?;
            let decrypted = backup::verify_and_decrypt_event_for_epoch(
                event,
                &social_keys,
                author_epoch,
                expected_prev_hash,
            )?;
            expected_prev_hash = Some(event.event_hash());
            last_social_epoch = Some(event.epoch);
            last_social_seq = event.seq;
            if let Some(payload) = decrypted {
                items.push(DecryptedFeedItem {
                    seq: event.seq,
                    epoch: event.epoch,
                    event_hash: event.event_hash(),
                    author_pubkey_hash: event.author_pubkey_hash,
                    payload,
                });
            }
        }
        Ok(items)
    }

    /// Create an immutable server snapshot pointer with an AEAD-encrypted label.
    pub async fn create_server_snapshot(
        &self,
        path: &Path,
        label: &str,
    ) -> Result<SnapshotRecord, CoreError> {
        let mut state = load_server_state(path)?;
        let (_root_public, device) = self.load_identity_keys()?;
        self.sync_epochs(&mut state).await?;
        let (vcs_keys, _social_keys) =
            backup::unwrap_all_epoch_keys_for_kem(&state.epochs, &device.kem)?;

        let current_epoch = state.current_epoch()?.epoch;
        let current_vcs_key = vcs_keys
            .get(&current_epoch)
            .ok_or(VcsError::MissingEpochKey(current_epoch))?;
        let enc_key = Zeroizing::new(current_vcs_key.manifest_enc_key());
        let label_env = seal_envelope(
            &enc_key,
            AadContext {
                protocol_version: PROTOCOL_VERSION,
                repo_id: state.repo_id,
                epoch: current_epoch,
                object_type: ObjectType::RepoManifest,
            },
            label.as_bytes(),
        )?;
        let record = self
            .transport
            .create_snapshot(state.repo_id, state.pin.manifest_seq, &label_env)
            .await?;
        save_repo_state(path, &state)?;
        Ok(record)
    }

    /// List encrypted snapshot pointers recorded by the server for this repository.
    pub async fn list_server_snapshots(
        &self,
        path: &Path,
    ) -> Result<Vec<SnapshotRecord>, CoreError> {
        let state = load_server_state(path)?;
        Ok(self.transport.list_snapshots(state.repo_id).await?)
    }

    /// Export a self-contained, PQC-signed `.ngbak` cold backup archive to `out_file`.
    ///
    /// Strictly non-mutating on local `.git` and `LocalStatePin`: verifies epoch chain, social
    /// event chain + epoch monotonicity, manifest signature + AAD, chunk epoch bindings, and AEAD
    /// integrity of every downloaded pack before writing `out_file`.
    pub async fn export_cold_backup(
        &self,
        path: &Path,
        out_file: &Path,
    ) -> Result<BackupSummary, CoreError> {
        let mut snapshot_state = load_server_state(path)?;
        let (root_public, device) = self.load_identity_keys()?;
        self.sync_epochs(&mut snapshot_state).await?;
        let (vcs_keys, social_keys) =
            backup::unwrap_all_epoch_keys_for_kem(&snapshot_state.epochs, &device.kem)?;

        self.sync_social_events(&mut snapshot_state, &social_keys)
            .await?;

        let latest_manifest = self
            .transport
            .fetch_latest_manifest(snapshot_state.repo_id)
            .await?;
        let mut chunks = Vec::new();
        if let Some(manifest) = &latest_manifest {
            if manifest.repo_id != snapshot_state.repo_id {
                return Err(CoreError::Sync(SyncError::Protocol(
                    "manifest repo_id mismatch during backup export".into(),
                )));
            }
            let author_epoch = find_epoch(&snapshot_state.epochs, manifest.epoch)?;
            let payload =
                backup::verify_and_decrypt_manifest_for_epoch(manifest, &vcs_keys, author_epoch)?;
            let mut candidate_pin = snapshot_state.pin.clone();
            candidate_pin.verify_and_advance_manifest(manifest)?;

            let unique_ids = collect_unique_chunk_ids(&payload.pack_manifest);
            if !unique_ids.is_empty() {
                chunks =
                    download_blobs_batched(&self.transport, snapshot_state.repo_id, &unique_ids)
                        .await?;
                let chunk_map: HashMap<[u8; 32], EncryptedBlobChunk> =
                    chunks.iter().map(|c| (c.blob_id, c.clone())).collect();
                backup::verify_pack_chunk_epochs(&payload.pack_manifest, &chunk_map)?;
                // Verify AEAD and keyed blob_id integrity of every pack before signing .ngbak.
                for pack in &payload.pack_manifest {
                    let _ = decrypt_and_join_pack(
                        snapshot_state.repo_id,
                        &vcs_keys,
                        &pack.chunk_ids,
                        &chunk_map,
                    )?;
                }
            }
        }

        let profile_key = social_keys
            .get(&snapshot_state.current_epoch()?.epoch)
            .ok_or(CoreError::NotAuthorizedInBackup)?;
        let registry =
            member_profiles::ProfileRegistry::new(self.state_dir(), &snapshot_state.epochs)?;
        registry.merge_restored_snapshot(path)?;
        let profiles = registry.seal_snapshot(profile_key)?;
        backup::build_and_write_cold_backup(
            snapshot_state.repo_id,
            snapshot_state.epochs,
            latest_manifest,
            snapshot_state.social_events,
            chunks,
            &device.signing,
            root_public.pubkey_hash(),
            out_file,
            profiles,
        )
    }

    /// Restore a `.ngbak` cold backup while honoring the archive's `strict_human_presence` policy
    /// through this client's [`HumanApprovalGate`].
    pub async fn restore_cold_backup_with_gate(
        &self,
        backup_file: &Path,
        recovery_kit_bytes: &[u8],
        passphrase: &str,
        dest_dir: &Path,
    ) -> Result<RestoredRepoSummary, CoreError> {
        let dest_existed_empty = backup::check_dest_dir_untouched(dest_dir)?;
        let bytes = std::fs::read(backup_file)?;
        let (archive, profiles) = backup::parse_with_profiles(&bytes)?;
        let latest_policy = archive
            .epochs
            .last()
            .expect("epochs verified non-empty")
            .policy;
        enforce_strict_mode(
            &latest_policy,
            self.approval_gate.as_ref(),
            ApprovalAction::RestoreBackup {
                repo_name: archive.repo_id.to_string(),
            },
        )
        .await?;
        backup::restore_verified_archive(
            archive,
            recovery_kit_bytes,
            passphrase,
            dest_dir,
            dest_existed_empty,
            profiles,
        )
    }

    /// Return the short `state_root_fingerprint` for the locally pinned manifest at `path`.
    pub fn state_root_fingerprint(&self, path: &Path) -> Result<Option<String>, CoreError> {
        let state = load_repo_state(path)?;
        Ok(state.state_root_fingerprint())
    }

    /// List repositories registered in `<state_dir>/repos.json`.
    pub fn list_repos(&self) -> Result<Vec<RepoRegistryEntry>, CoreError> {
        self.store.list_repos()
    }

    /// Load summary info for a tracked repository at `path`.
    pub fn repo_info(&self, path: &Path) -> Result<RepoInfo, CoreError> {
        let state = load_repo_state(path)?;
        repo_info_from_state(path, &state)
    }

    fn load_identity_keys(&self) -> Result<(UserPublicBundle, DeviceIdentity), CoreError> {
        let root_public = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?;
        let device = self
            .vault
            .load_device_identity()?
            .ok_or(CoreError::IdentityNotInitialized)?;
        Ok((root_public, device))
    }

    async fn sync_epochs(&self, state: &mut LocalRepoState) -> Result<(), CoreError> {
        let since_epoch = match state.epochs.last() {
            Some(last) => last
                .epoch
                .checked_add(1)
                .ok_or_else(|| CoreError::Store("epoch counter overflow".into()))?,
            None => 0,
        };
        let incoming = self
            .transport
            .fetch_epochs(state.repo_id, since_epoch)
            .await?;
        if incoming.is_empty() {
            if state.epochs.is_empty() {
                return Err(CoreError::Store(
                    "server returned empty epoch history".into(),
                ));
            }
            return Ok(());
        }
        verify_epoch_chain(state.repo_id, &state.epochs, &incoming)?;
        state.epochs.extend(incoming);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn rotate_and_push_epoch(
        &self,
        path: &Path,
        state: &mut LocalRepoState,
        prev_epoch: &EpochBundle,
        new_members: Vec<MemberEntry>,
        new_policy: RepoPolicy,
        grant_social_history_to: &[[u8; 32]],
        device: &DeviceIdentity,
        root_public: &UserPublicBundle,
    ) -> Result<u64, CoreError> {
        let (vcs_keys, social_keys) =
            backup::unwrap_all_epoch_keys_for_kem(&state.epochs, &device.kem)?;

        let prev_vcs_history: Vec<VcsEpochKey> = match new_policy.code_history {
            CodeHistoryPolicy::Full => collect_ordered_vcs_keys(&vcs_keys, prev_epoch.epoch),
            CodeHistoryPolicy::FreshBaseline => Vec::new(),
        };
        let prev_social_history: Vec<SocialEpochKey> = match new_policy.social_history {
            SocialHistoryPolicy::Full => {
                collect_ordered_social_keys(&social_keys, prev_epoch.epoch)
            }
            // Under FromJoin, wrap only the immediate previous epoch key to existing members so
            // earlier members who joined later under FromJoin never gain older pre-join keys.
            SocialHistoryPolicy::FromJoin => social_keys
                .get(&prev_epoch.epoch)
                .cloned()
                .into_iter()
                .collect(),
        };

        let prefetched_prev_refs = if new_policy.code_history == CodeHistoryPolicy::FreshBaseline {
            let remote_manifest = self.transport.fetch_latest_manifest(state.repo_id).await?;
            let prev_refs = if let Some(remote_m) = remote_manifest.as_ref() {
                if remote_m.repo_id != state.repo_id {
                    return Err(CoreError::Sync(SyncError::Protocol(
                        "manifest repo_id mismatch".into(),
                    )));
                }
                let author_epoch = find_epoch(&state.epochs, remote_m.epoch)?;
                let mut candidate_pin = state.pin.clone();
                match backup::verify_and_decrypt_manifest_for_epoch(
                    remote_m,
                    &vcs_keys,
                    author_epoch,
                ) {
                    Ok(payload) => {
                        candidate_pin.verify_and_advance_manifest(remote_m)?;
                        Some(payload.refs)
                    }
                    Err(CoreError::Vcs(VcsError::MissingEpochKey(_))) => None,
                    Err(err) => return Err(err),
                }
            } else {
                match state.latest_manifest.as_ref() {
                    Some(prev_m) => {
                        let prev_epoch_bundle = find_epoch(&state.epochs, prev_m.epoch)?;
                        match backup::verify_and_decrypt_manifest_for_epoch(
                            prev_m,
                            &vcs_keys,
                            prev_epoch_bundle,
                        ) {
                            Ok(payload) => Some(payload.refs),
                            Err(CoreError::Vcs(VcsError::MissingEpochKey(_))) => None,
                            Err(err) => return Err(err),
                        }
                    }
                    None => None,
                }
            };
            let branch_ref = baseline_branch_ref(path, prev_refs.as_ref())?;
            let (_, orphan_refs, _) =
                export_fresh_baseline_bundle(path, &branch_ref, FRESH_BASELINE_COMMIT_MSG)?;
            ensure_fresh_baseline_safe(path, prev_refs.as_ref(), &branch_ref, &orphan_refs)?;
            Some(prev_refs)
        } else {
            None
        };

        let (next_epoch, next_vcs_key, _next_social_key) = rotate_epoch(
            prev_epoch,
            &prev_vcs_history,
            &prev_social_history,
            new_members,
            new_policy,
            &device.signing,
            root_public.pubkey_hash(),
            grant_social_history_to,
        )?;
        self.transport
            .push_epoch(prev_epoch.epoch, &next_epoch)
            .await?;
        let epoch_num = next_epoch.epoch;
        let needs_fresh_baseline = next_epoch.policy.code_history
            == CodeHistoryPolicy::FreshBaseline
            && next_epoch.encrypted_vcs_history_bag.is_none();
        state.epochs.push(next_epoch);
        // Persist the rotated epoch immediately so a later fresh-baseline failure never desyncs state.
        save_repo_state(path, state)?;

        if needs_fresh_baseline {
            let prev_refs = prefetched_prev_refs.flatten();
            self.push_fresh_baseline_pack(
                path,
                state,
                &next_vcs_key,
                prev_refs.as_ref(),
                device,
                root_public,
            )
            .await?;
            save_repo_state(path, state)?;
        }

        Ok(epoch_num)
    }

    async fn push_fresh_baseline_pack(
        &self,
        path: &Path,
        state: &mut LocalRepoState,
        next_vcs_key: &VcsEpochKey,
        prev_refs: Option<&BTreeMap<String, String>>,
        device: &DeviceIdentity,
        root_public: &UserPublicBundle,
    ) -> Result<(), CoreError> {
        let branch_ref = baseline_branch_ref(path, prev_refs)?;
        let (bundle, refs_map, exported_oids) =
            export_fresh_baseline_bundle(path, &branch_ref, FRESH_BASELINE_COMMIT_MSG)?;
        ensure_fresh_baseline_safe(path, prev_refs, &branch_ref, &refs_map)?;
        let prior_manifest_older_epoch = state
            .latest_manifest
            .as_ref()
            .is_some_and(|m| m.epoch < next_vcs_key.epoch);
        if bundle.is_empty() && !prior_manifest_older_epoch {
            return Ok(());
        }

        let pack_manifest = if !bundle.is_empty() {
            let (chunk_ids, chunks) = split_and_encrypt_pack(state.repo_id, next_vcs_key, &bundle)?;
            upload_blobs_batched(&self.transport, state.repo_id, &chunks).await?;
            let pack_id = *blake3::hash(&bundle).as_bytes();
            vec![PackRecord {
                pack_id,
                epoch: next_vcs_key.epoch,
                chunk_ids,
            }]
        } else {
            Vec::new()
        };

        let expected_seq = state.pin.manifest_seq;
        let next_seq = expected_seq
            .checked_add(1)
            .ok_or_else(|| CoreError::Store("manifest sequence overflow".into()))?;
        let prev_state_hash = if state.pin.manifest_seq == 0 && state.pin.manifest_hash == [0u8; 32]
        {
            None
        } else {
            Some(state.pin.manifest_hash)
        };

        let manifest = create_signed_manifest(
            state.repo_id,
            next_vcs_key,
            next_seq,
            prev_state_hash,
            &ManifestPayload {
                repo_name: state.repo_name.clone(),
                refs: refs_map,
                pack_manifest,
            },
            &device.signing,
            root_public.pubkey_hash(),
        )?;
        self.transport
            .push_manifest_cas(expected_seq, &manifest)
            .await?;
        state.pin.verify_and_advance_manifest(&manifest)?;
        state.latest_manifest = Some(manifest);
        state.known_oids = exported_oids;
        Ok(())
    }

    async fn sync_social_events(
        &self,
        state: &mut LocalRepoState,
        social_keys: &HashMap<u64, SocialEpochKey>,
    ) -> Result<usize, CoreError> {
        let incoming = self
            .transport
            .fetch_social_events(state.repo_id, state.pin.social_seq)
            .await?;
        let mut added = 0usize;
        let mut last_social_epoch = state.social_events.last().map(|e| e.epoch);
        for event in incoming {
            if event.repo_id != state.repo_id {
                return Err(CoreError::Sync(SyncError::Protocol(
                    "social event repo_id mismatch".into(),
                )));
            }
            if let Some(prev_epoch) = last_social_epoch {
                if event.epoch < prev_epoch {
                    return Err(CoreError::Sync(SyncError::RollbackDetected {
                        pinned_seq: state.pin.social_seq,
                        received_seq: event.seq,
                    }));
                }
            }
            let author_epoch = find_epoch(&state.epochs, event.epoch)?;
            // ALWAYS verify chain linkage, AAD, and Hybrid PQC signature before advancing LocalStatePin.
            let _decrypted = backup::verify_and_decrypt_event_for_epoch(
                &event,
                social_keys,
                author_epoch,
                state.pin.social_hash,
            )?;
            state.pin.verify_and_advance_social(&event)?;
            last_social_epoch = Some(event.epoch);
            state.social_events.push(event);
            added += 1;
        }
        Ok(added)
    }

    async fn push_social_event_unchecked(
        &self,
        state: &mut LocalRepoState,
        social_key: &SocialEpochKey,
        kind: SocialEventKind,
        device: &DeviceIdentity,
        root_public: &UserPublicBundle,
    ) -> Result<u64, CoreError> {
        let expected_seq = state.pin.social_seq;
        let next_seq = expected_seq
            .checked_add(1)
            .ok_or_else(|| CoreError::Store("social sequence overflow".into()))?;
        let payload = SocialEventPayload {
            author_display_hint: short_hex(&root_public.pubkey_hash()),
            created_at_unix: Utc::now().timestamp(),
            kind,
        };
        let event = create_signed_event(
            state.repo_id,
            social_key,
            next_seq,
            state.pin.social_hash,
            &payload,
            &device.signing,
            root_public.pubkey_hash(),
        )?;
        self.transport
            .push_social_event(expected_seq, &event)
            .await?;
        state.pin.verify_and_advance_social(&event)?;
        let seq = event.seq;
        state.social_events.push(event);
        Ok(seq)
    }

    async fn fetch_into_state(
        &self,
        path: &Path,
        state: &mut LocalRepoState,
    ) -> Result<(FetchSummary, Option<BTreeMap<String, String>>), CoreError> {
        let (root_public, device) = self.load_identity_keys()?;
        self.sync_epochs(state).await?;
        let (vcs_keys, social_keys) =
            backup::unwrap_all_epoch_keys_for_kem(&state.epochs, &device.kem)?;

        let mut remote_refs = None;
        if let Some(manifest) = self.transport.fetch_latest_manifest(state.repo_id).await? {
            if manifest.repo_id != state.repo_id {
                return Err(CoreError::Sync(SyncError::Protocol(
                    "manifest repo_id mismatch".into(),
                )));
            }
            let author_epoch = find_epoch(&state.epochs, manifest.epoch)?;
            // ALWAYS verify signature, AAD, and decrypt before touching LocalStatePin.
            let payload =
                backup::verify_and_decrypt_manifest_for_epoch(&manifest, &vcs_keys, author_epoch)?;

            let already_pinned = state.pin.manifest_seq == manifest.seq
                && state.pin.manifest_hash == manifest.state_hash()
                && state.pin.manifest_epoch == manifest.epoch;

            let mut candidate_pin = state.pin.clone();
            candidate_pin.verify_and_advance_manifest(&manifest)?;

            if !already_pinned {
                let unique_ids = collect_unique_chunk_ids(&payload.pack_manifest);
                let downloaded = if unique_ids.is_empty() {
                    Vec::new()
                } else {
                    download_blobs_batched(&self.transport, state.repo_id, &unique_ids).await?
                };
                let chunk_map: HashMap<[u8; 32], EncryptedBlobChunk> =
                    downloaded.into_iter().map(|c| (c.blob_id, c)).collect();
                backup::verify_pack_chunk_epochs(&payload.pack_manifest, &chunk_map)?;

                let mut decoded_packs = Vec::with_capacity(payload.pack_manifest.len());
                for pack in &payload.pack_manifest {
                    decoded_packs.push(decrypt_and_join_pack(
                        state.repo_id,
                        &vcs_keys,
                        &pack.chunk_ids,
                        &chunk_map,
                    )?);
                }

                if decoded_packs.is_empty() {
                    import_git_objects_bundle(path, &[], &payload.refs)?;
                } else {
                    for (idx, pack_bytes) in decoded_packs.iter().enumerate() {
                        let refs = if idx + 1 == decoded_packs.len() {
                            &payload.refs
                        } else {
                            &BTreeMap::new()
                        };
                        import_git_objects_bundle(path, pack_bytes, refs)?;
                        state
                            .known_oids
                            .extend(backup::extract_bundle_oids(pack_bytes));
                    }
                }
            }

            state.pin = candidate_pin;
            state.repo_name = payload.repo_name;
            remote_refs = Some(payload.refs);
            state.latest_manifest = Some(manifest);
        }

        let new_social_events = self.sync_social_events(state, &social_keys).await?;
        // Older servers and offline profile mailboxes must not block repository fetch.
        if let Some(key) = social_keys.get(&state.current_epoch()?.epoch) {
            let _ = self
                .sync_member_profiles(path, state, root_public.pubkey_hash(), &device, key)
                .await;
        }
        let summary = FetchSummary {
            repo_id: state.repo_id,
            epoch: state.current_epoch()?.epoch,
            manifest_seq: state.latest_manifest.as_ref().map(|m| m.seq),
            new_social_events,
            state_root_fingerprint: state.state_root_fingerprint(),
        };
        Ok((summary, remote_refs))
    }

    async fn sync_member_profiles(
        &self,
        path: &Path,
        state: &LocalRepoState,
        author: [u8; 32],
        device: &DeviceIdentity,
        key: &SocialEpochKey,
    ) -> Result<(), CoreError> {
        let registry = member_profiles::ProfileRegistry::new(self.state_dir(), &state.epochs)?;
        registry.merge_restored_snapshot(path)?;
        for member in &state.current_epoch()?.members {
            if member.role != Role::Admin || member.user_pubkey_hash == author {
                continue;
            }
            if let Ok(Some(packet)) = self
                .transport
                .fetch_profiles(
                    state.repo_id,
                    member.user_pubkey_hash,
                    key.epoch,
                    registry.revision()?,
                    false,
                )
                .await
            {
                if packet.author == member.user_pubkey_hash {
                    let _ = registry.receive_packet(&packet, key);
                }
            }
        }
        if registry.can_confirm(device) {
            for member in &state.current_epoch()?.members {
                if let Ok(Some(packet)) = self
                    .transport
                    .fetch_profiles(state.repo_id, member.user_pubkey_hash, key.epoch, 0, true)
                    .await
                {
                    if packet.author == member.user_pubkey_hash && packet.is_request() {
                        let _ = registry.receive_request(&packet, key, device);
                    }
                }
            }
        } else if let Some(packet) = registry.pending_request_packet(author, device, key)? {
            self.transport.publish_profiles(&packet).await?;
        }
        if let Some(packet) = registry.publish_packet(author, device, key)? {
            self.transport.publish_profiles(&packet).await?;
        }
        Ok(())
    }

    async fn pull_into_state(
        &self,
        path: &Path,
        state: &mut LocalRepoState,
    ) -> Result<(PullSummary, Option<BTreeMap<String, String>>), CoreError> {
        let (fetch, refs) = self.fetch_into_state(path, state).await?;
        let (checked_out_ref, checked_out_commit) = if let Some(ref refs_map) = refs {
            if let Some(target_ref) = backup::select_default_checkout_ref(refs_map) {
                if let Some(branch) = target_ref.strip_prefix("refs/remotes/netground/") {
                    backup::point_unborn_head_to_branch(path, branch)?;
                }
                let outcome = checkout_ref_safely(
                    path,
                    &target_ref,
                    SafeCheckoutOptions {
                        require_fast_forward: true,
                        allow_unborn_head: true,
                    },
                )?;
                (Some(target_ref), Some(outcome.new_head))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        Ok((
            PullSummary {
                fetch,
                checked_out_ref,
                checked_out_commit,
            },
            refs,
        ))
    }
}

// The server pin and server archive describe a single linear history.
// Never send P2P state to this transport or replace it with a server checkout.
fn load_server_state(path: &Path) -> Result<LocalRepoState, CoreError> {
    let state = load_repo_state(path)?;
    if state.sync_mode != RepoSyncMode::Server {
        return Err(CoreError::InvalidArgument(
            "server operation unavailable for a P2P repository".into(),
        ));
    }
    Ok(state)
}

fn check_server_destination(path: &Path) -> Result<(), CoreError> {
    if repo_state_path(path).try_exists()? {
        load_server_state(path)?;
    }
    Ok(())
}

fn baseline_branch_ref(
    path: &Path,
    prev_refs: Option<&BTreeMap<String, String>>,
) -> Result<String, CoreError> {
    if let Some(branch_ref) = ng_vcs::read_head_branch_ref(path)? {
        return Ok(branch_ref);
    }
    if let Some(refs) = prev_refs {
        if let Some(default_ref) = backup::select_default_checkout_ref(refs) {
            if let Some(branch) = default_ref.strip_prefix("refs/remotes/netground/") {
                return Ok(format!("refs/heads/{branch}"));
            }
        }
    }
    Ok("refs/heads/main".to_owned())
}

fn all_remote_heads_in_local_ancestry(
    path: &Path,
    prev_refs: &BTreeMap<String, String>,
) -> Result<bool, CoreError> {
    for (ref_name, oid_hex) in prev_refs {
        if !ref_name.starts_with("refs/heads/") {
            continue;
        }
        if !commit_is_ancestor(path, oid_hex, ref_name)? {
            return Ok(false);
        }
    }
    Ok(true)
}

fn ensure_fresh_baseline_safe(
    path: &Path,
    prev_refs: Option<&BTreeMap<String, String>>,
    branch_ref: &str,
    orphan_refs: &BTreeMap<String, String>,
) -> Result<(), CoreError> {
    let Some(remote_refs) =
        prev_refs.filter(|refs| refs.keys().any(|k| k.starts_with("refs/heads/")))
    else {
        return Ok(());
    };
    if all_remote_heads_in_local_ancestry(path, remote_refs)? || remote_refs == orphan_refs {
        return Ok(());
    }
    Err(fresh_baseline_non_fast_forward(
        path,
        remote_refs,
        branch_ref,
        orphan_refs,
    )?)
}

fn fresh_baseline_non_fast_forward(
    path: &Path,
    remote_refs: &BTreeMap<String, String>,
    branch_ref: &str,
    orphan_refs: &BTreeMap<String, String>,
) -> Result<CoreError, CoreError> {
    let local_head = ng_vcs::list_commit_history(path, None, 1)?
        .into_iter()
        .next()
        .map(|c| c.oid)
        .or_else(|| orphan_refs.get(branch_ref).cloned())
        .unwrap_or_else(|| "unborn".to_owned());
    let remote_head = remote_refs
        .get(branch_ref)
        .or_else(|| {
            remote_refs
                .iter()
                .find(|(k, _)| k.starts_with("refs/heads/"))
                .map(|(_, v)| v)
        })
        .cloned()
        .unwrap_or_else(|| "unknown".to_owned());
    Ok(CoreError::Vcs(VcsError::NonFastForward {
        local_head,
        remote_head,
    }))
}

fn find_epoch(epochs: &[EpochBundle], epoch: u64) -> Result<&EpochBundle, CoreError> {
    epochs
        .iter()
        .find(|e| e.epoch == epoch)
        .ok_or_else(|| CoreError::Store(format!("missing epoch bundle {epoch}")))
}

fn collect_ordered_vcs_keys(keys: &HashMap<u64, VcsEpochKey>, max_epoch: u64) -> Vec<VcsEpochKey> {
    let mut entries: Vec<(&u64, &VcsEpochKey)> =
        keys.iter().filter(|(e, _)| **e <= max_epoch).collect();
    entries.sort_by_key(|(e, _)| **e);
    entries.into_iter().map(|(_, k)| k.clone()).collect()
}

fn collect_ordered_social_keys(
    keys: &HashMap<u64, SocialEpochKey>,
    max_epoch: u64,
) -> Vec<SocialEpochKey> {
    let mut entries: Vec<(&u64, &SocialEpochKey)> =
        keys.iter().filter(|(e, _)| **e <= max_epoch).collect();
    entries.sort_by_key(|(e, _)| **e);
    entries.into_iter().map(|(_, k)| k.clone()).collect()
}

fn collect_unique_chunk_ids(packs: &[PackRecord]) -> Vec<[u8; 32]> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for pack in packs {
        for id in &pack.chunk_ids {
            if seen.insert(*id) {
                out.push(*id);
            }
        }
    }
    out
}

async fn upload_blobs_batched<T: SyncTransport>(
    transport: &T,
    repo_id: Uuid,
    chunks: &[EncryptedBlobChunk],
) -> Result<(), CoreError> {
    if chunks.is_empty() {
        return Ok(());
    }
    let mut batch: Vec<EncryptedBlobChunk> = Vec::new();
    let mut est_bytes = 16usize;

    for chunk in chunks {
        let chunk_est = 32 + 8 + 96 + chunk.envelope.ciphertext.len();
        if !batch.is_empty()
            && (batch.len() >= MAX_UPLOAD_BATCH_COUNT
                || est_bytes.saturating_add(chunk_est) > MAX_UPLOAD_BATCH_BYTES)
        {
            transport.upload_blobs(repo_id, &batch).await?;
            batch.clear();
            est_bytes = 16;
        }
        batch.push(chunk.clone());
        est_bytes = est_bytes.saturating_add(chunk_est);
    }

    if !batch.is_empty() {
        transport.upload_blobs(repo_id, &batch).await?;
    }
    Ok(())
}

async fn download_blobs_batched<T: SyncTransport>(
    transport: &T,
    repo_id: Uuid,
    blob_ids: &[[u8; 32]],
) -> Result<Vec<EncryptedBlobChunk>, CoreError> {
    let mut out = Vec::with_capacity(blob_ids.len());
    for batch in blob_ids.chunks(MAX_DOWNLOAD_BATCH_COUNT) {
        let received = transport.download_blobs(repo_id, batch).await?;
        out.extend(received);
    }
    Ok(out)
}

fn repo_info_from_state(path: &Path, state: &LocalRepoState) -> Result<RepoInfo, CoreError> {
    let current = state.current_epoch()?;
    Ok(RepoInfo {
        repo_id: state.repo_id,
        repo_name: state.repo_name.clone(),
        local_path: path.to_path_buf(),
        epoch: current.epoch,
        manifest_seq: state.pin.manifest_seq,
        social_seq: state.pin.social_seq,
        state_root_fingerprint: state.state_root_fingerprint(),
        policy: current.policy,
    })
}

fn short_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(16);
    for &b in &bytes[..8] {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
