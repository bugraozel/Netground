//! Hybrid PQC-signed `.ngbak` cold backup export and server-less Recovery Kit restore.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use ng_crypto::{
    unwrap_epoch_keys_for_member, verify_epoch_bundle, EncryptedEnvelope, EpochBundle,
    HybridKemKeypair, HybridSignature, HybridSigningKeypair, HybridVerifyingKey, MemberEntry,
    RecoveryKit, SocialEpochKey, VcsEpochKey,
};
use ng_social::{verify_and_decrypt_event, SignedSocialEvent};
use ng_sync::LocalStatePin;
use ng_vcs::{
    checkout_ref_to_worktree, decrypt_and_join_pack, import_git_objects_bundle,
    verify_and_decrypt_manifest, EncryptedBlobChunk, ManifestPayload, PackRecord, SignedManifest,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::member_profiles::ProfileRegistry;
use crate::store::{save_repo_state, write_file_atomic, LocalRepoState, RepoSyncMode};
use crate::{CoreError, DecryptedFeedItem};

/// Fixed 8-byte header identifying Netground `.ngbak` cold backup archives.
pub const COLD_BACKUP_MAGIC: &[u8; 8] = b"NGBAK001";
const PROFILE_BACKUP_MAGIC: &[u8; 8] = b"NGBAK003";
const PROFILE_BACKUP_DOMAIN: &str = "netground-v1-server-backup-profiles";

/// Domain separator for hybrid PQC signatures covering `.ngbak` cold backup archives.
pub const COLD_BACKUP_SIG_DOMAIN: &str = "netground-v1-cold-backup";

/// Serializable `.ngbak` cold backup payload written directly after [`COLD_BACKUP_MAGIC`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ColdBackupArchive {
    pub repo_id: Uuid,
    pub epochs: Vec<EpochBundle>,
    pub latest_manifest: Option<SignedManifest>,
    pub social_events: Vec<SignedSocialEvent>,
    pub chunks: Vec<EncryptedBlobChunk>,
    pub exporter_pubkey_hash: [u8; 32],
    pub archive_signature: HybridSignature,
}

#[derive(Serialize)]
struct ColdBackupSignable<'a> {
    repo_id: Uuid,
    epochs: &'a [EpochBundle],
    latest_manifest: &'a Option<SignedManifest>,
    social_events: &'a [SignedSocialEvent],
    chunks: &'a [EncryptedBlobChunk],
    exporter_pubkey_hash: [u8; 32],
}

/// Summary returned after exporting a `.ngbak` cold backup archive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackupSummary {
    pub repo_id: Uuid,
    pub epoch: u64,
    pub manifest_seq: Option<u64>,
    pub social_event_count: usize,
    pub chunk_count: usize,
    pub archive_bytes: u64,
    pub out_file: PathBuf,
}

/// Summary returned after restoring a `.ngbak` cold backup archive completely offline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredRepoSummary {
    pub repo_id: Uuid,
    pub repo_name: String,
    pub epoch: u64,
    pub manifest_seq: Option<u64>,
    pub checked_out_ref: Option<String>,
    pub checked_out_commit: Option<String>,
    pub restored_feed_items: Vec<DecryptedFeedItem>,
}

struct TempDirGuard(Option<PathBuf>);

impl TempDirGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }

    fn path(&self) -> &Path {
        self.0.as_deref().expect("staging path still owned")
    }

    fn disarm(&mut self) -> PathBuf {
        self.0.take().expect("staging path still owned")
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_dir_all(path);
        }
    }
}

/// Build, hybrid-PQC sign, and atomically write a `.ngbak` cold backup archive to `out_file`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_and_write_cold_backup(
    repo_id: Uuid,
    epochs: Vec<EpochBundle>,
    latest_manifest: Option<SignedManifest>,
    social_events: Vec<SignedSocialEvent>,
    chunks: Vec<EncryptedBlobChunk>,
    exporter_signer: &HybridSigningKeypair,
    exporter_pubkey_hash: [u8; 32],
    out_file: &Path,
    profiles: Option<EncryptedEnvelope>,
) -> Result<BackupSummary, CoreError> {
    let latest_epoch = epochs
        .last()
        .ok_or_else(|| CoreError::Store("cannot export backup without epoch bundles".into()))?
        .epoch;
    let manifest_seq = latest_manifest.as_ref().map(|m| m.seq);
    let social_event_count = social_events.len();
    let chunk_count = chunks.len();

    let signable = ColdBackupSignable {
        repo_id,
        epochs: &epochs,
        latest_manifest: &latest_manifest,
        social_events: &social_events,
        chunks: &chunks,
        exporter_pubkey_hash,
    };
    let signable_bytes = postcard::to_stdvec(&signable)
        .map_err(|e| CoreError::Store(format!("failed to encode cold backup payload: {e}")))?;
    let archive_signature = exporter_signer.sign(COLD_BACKUP_SIG_DOMAIN, &signable_bytes);

    let archive = ColdBackupArchive {
        repo_id,
        epochs,
        latest_manifest,
        social_events,
        chunks,
        exporter_pubkey_hash,
        archive_signature,
    };
    let encoded_archive = postcard::to_stdvec(&archive)
        .map_err(|e| CoreError::Store(format!("failed to encode cold backup archive: {e}")))?;

    let mut out_bytes = Vec::with_capacity(COLD_BACKUP_MAGIC.len() + encoded_archive.len());
    out_bytes.extend_from_slice(if profiles.is_some() {
        PROFILE_BACKUP_MAGIC
    } else {
        COLD_BACKUP_MAGIC
    });
    out_bytes.extend_from_slice(&encoded_archive);
    if let Some(profiles) = profiles {
        postcard::to_io(&profiles, &mut out_bytes).map_err(bad_archive)?;
        let signature = exporter_signer.sign(PROFILE_BACKUP_DOMAIN, &out_bytes);
        postcard::to_io(&signature, &mut out_bytes).map_err(bad_archive)?;
    }

    write_file_atomic(out_file, &out_bytes)?;

    Ok(BackupSummary {
        repo_id,
        epoch: latest_epoch,
        manifest_seq,
        social_event_count,
        chunk_count,
        archive_bytes: out_bytes.len() as u64,
        out_file: out_file.to_path_buf(),
    })
}

/// Parse a `.ngbak` archive, reject trailing bytes, verify the full `EpochBundle` chain, and
/// verify the exporter's Hybrid PQC signature against the latest verified epoch.
pub fn parse_and_verify_cold_backup(bytes: &[u8]) -> Result<ColdBackupArchive, CoreError> {
    parse_with_profiles(bytes).map(|(archive, _)| archive)
}

pub(crate) fn parse_with_profiles(
    bytes: &[u8],
) -> Result<(ColdBackupArchive, Option<EncryptedEnvelope>), CoreError> {
    let has_profiles = bytes.starts_with(PROFILE_BACKUP_MAGIC);
    if !has_profiles && !bytes.starts_with(COLD_BACKUP_MAGIC) {
        return Err(CoreError::BackupIntegrityFailed(
            "invalid .ngbak magic header".into(),
        ));
    }

    let (archive, rest) =
        postcard::take_from_bytes::<ColdBackupArchive>(&bytes[COLD_BACKUP_MAGIC.len()..]).map_err(
            |e| CoreError::BackupIntegrityFailed(format!("corrupt .ngbak archive encoding: {e}")),
        )?;
    let profiles = if has_profiles {
        let (profiles, tail) =
            postcard::take_from_bytes::<EncryptedEnvelope>(rest).map_err(bad_archive)?;
        let (signature, extra) =
            postcard::take_from_bytes::<HybridSignature>(tail).map_err(bad_archive)?;
        if !extra.is_empty()
            || profiles.ciphertext.len() > crate::member_profiles::MAX_PROFILE_ENVELOPE_BYTES
        {
            return Err(bad_archive("invalid profile backup extension"));
        }
        Some((profiles, signature, &bytes[..bytes.len() - tail.len()]))
    } else if !rest.is_empty() {
        return Err(CoreError::BackupIntegrityFailed(
            "unexpected trailing bytes in .ngbak archive".into(),
        ));
    } else {
        None
    };

    if archive.epochs.is_empty() {
        return Err(CoreError::BackupIntegrityFailed(
            "backup contains no epoch bundles".into(),
        ));
    }

    for (idx, epoch_bundle) in archive.epochs.iter().enumerate() {
        if epoch_bundle.repo_id != archive.repo_id {
            return Err(CoreError::BackupIntegrityFailed(
                "epoch bundle repo_id mismatch in backup".into(),
            ));
        }
        let prev = if idx == 0 {
            if epoch_bundle.epoch != 0 {
                return Err(CoreError::BackupIntegrityFailed(
                    "backup epoch chain must start at epoch 0".into(),
                ));
            }
            None
        } else {
            Some(&archive.epochs[idx - 1])
        };
        verify_epoch_bundle(epoch_bundle, prev).map_err(|e| {
            CoreError::BackupIntegrityFailed(format!(
                "invalid epoch bundle at epoch {}: {e}",
                epoch_bundle.epoch
            ))
        })?;
    }

    let latest_epoch = archive.epochs.last().expect("epochs verified non-empty");
    let exporter = latest_epoch
        .members
        .iter()
        .find(|m| m.user_pubkey_hash == archive.exporter_pubkey_hash)
        .ok_or_else(|| {
            CoreError::BackupIntegrityFailed(
                "backup exporter is not an active member in latest epoch".into(),
            )
        })?;

    let signable = ColdBackupSignable {
        repo_id: archive.repo_id,
        epochs: &archive.epochs,
        latest_manifest: &archive.latest_manifest,
        social_events: &archive.social_events,
        chunks: &archive.chunks,
        exporter_pubkey_hash: archive.exporter_pubkey_hash,
    };
    let signable_bytes = postcard::to_stdvec(&signable)
        .map_err(|e| CoreError::BackupIntegrityFailed(format!("encoding error: {e}")))?;
    verify_member_sig(
        exporter,
        COLD_BACKUP_SIG_DOMAIN,
        &signable_bytes,
        &archive.archive_signature,
    )
    .map_err(|_| CoreError::BackupIntegrityFailed("invalid backup archive signature".into()))?;

    let profiles = profiles
        .map(|(profiles, signature, signed)| {
            verify_member_sig(exporter, PROFILE_BACKUP_DOMAIN, signed, &signature)
                .map_err(|_| bad_archive("invalid profile backup signature"))?;
            Ok::<_, CoreError>(profiles)
        })
        .transpose()?;
    Ok((archive, profiles))
}

/// Restore a `.ngbak` cold backup completely offline using any active member's `RecoveryKit`.
///
/// Verifies archive integrity, epoch chain, exporter PQC signature, member authorization,
/// manifest signature + AEAD, every chunk's `epoch == pack_record.epoch` binding, and social
/// event DAG BEFORE staging and atomically moving into `dest_dir`. On any failure, `dest_dir`
/// is left untouched.
pub fn restore_cold_backup(
    backup_file: &Path,
    recovery_kit_bytes: &[u8],
    passphrase: &str,
    dest_dir: &Path,
) -> Result<RestoredRepoSummary, CoreError> {
    let dest_existed_empty = check_dest_dir_untouched(dest_dir)?;

    let bytes = std::fs::read(backup_file)?;
    let (archive, profiles) = parse_with_profiles(&bytes)?;
    restore_verified_archive(
        archive,
        recovery_kit_bytes,
        passphrase,
        dest_dir,
        dest_existed_empty,
        profiles,
    )
}

pub(crate) fn restore_verified_archive(
    archive: ColdBackupArchive,
    recovery_kit_bytes: &[u8],
    passphrase: &str,
    dest_dir: &Path,
    dest_existed_empty: bool,
    profiles: Option<EncryptedEnvelope>,
) -> Result<RestoredRepoSummary, CoreError> {
    let root = RecoveryKit::open(recovery_kit_bytes, passphrase)?;
    let root_hash = root.pubkey_hash();
    let latest_epoch = archive.epochs.last().expect("epochs verified non-empty");

    if !latest_epoch
        .members
        .iter()
        .any(|m| m.user_pubkey_hash == root_hash)
    {
        return Err(CoreError::NotAuthorizedInBackup);
    }

    let (vcs_keys, social_keys) =
        unwrap_all_epoch_keys_for_kem(&archive.epochs, &root.recovery_kem).map_err(
            |err| match err {
                CoreError::Crypto(ng_crypto::CryptoError::AuthenticationFailed) => {
                    CoreError::NotAuthorizedInBackup
                }
                other => other,
            },
        )?;

    let mut chunk_map: HashMap<[u8; 32], EncryptedBlobChunk> =
        HashMap::with_capacity(archive.chunks.len());
    for chunk in archive.chunks {
        if chunk_map.insert(chunk.blob_id, chunk).is_some() {
            return Err(CoreError::BackupIntegrityFailed(
                "duplicate chunk blob_id in backup archive".into(),
            ));
        }
    }

    let epoch_map: HashMap<u64, &EpochBundle> =
        archive.epochs.iter().map(|e| (e.epoch, e)).collect();

    let mut pin = LocalStatePin::new(archive.repo_id);
    let mut repo_name = archive.repo_id.to_string();
    let mut decoded_packs: Vec<Vec<u8>> = Vec::new();
    let mut remote_refs: BTreeMap<String, String> = BTreeMap::new();
    let mut manifest_seq = None;

    if let Some(manifest) = &archive.latest_manifest {
        if manifest.repo_id != archive.repo_id {
            return Err(CoreError::BackupIntegrityFailed(
                "manifest repo_id mismatch in backup".into(),
            ));
        }
        let author_epoch = epoch_map.get(&manifest.epoch).ok_or_else(|| {
            CoreError::BackupIntegrityFailed(format!(
                "manifest references unknown epoch {}",
                manifest.epoch
            ))
        })?;
        let payload = verify_and_decrypt_manifest_for_epoch(manifest, &vcs_keys, author_epoch)?;
        // Pin ONLY after full signature and AEAD verification succeeds.
        pin.verify_and_advance_manifest(manifest)?;

        verify_pack_chunk_epochs(&payload.pack_manifest, &chunk_map)?;
        for pack in &payload.pack_manifest {
            let raw_pack =
                decrypt_and_join_pack(archive.repo_id, &vcs_keys, &pack.chunk_ids, &chunk_map)?;
            decoded_packs.push(raw_pack);
        }

        repo_name = payload.repo_name;
        remote_refs = payload.refs;
        manifest_seq = Some(manifest.seq);
    }

    let mut restored_feed_items = Vec::new();
    let mut expected_prev_hash: Option<[u8; 32]> = None;
    let mut last_social_epoch: Option<u64> = None;
    for event in &archive.social_events {
        if event.repo_id != archive.repo_id {
            return Err(CoreError::BackupIntegrityFailed(
                "social event repo_id mismatch in backup".into(),
            ));
        }
        if let Some(prev_epoch) = last_social_epoch {
            if event.epoch < prev_epoch {
                return Err(CoreError::BackupIntegrityFailed(format!(
                    "social event epoch rollback at seq {}: epoch {} < {}",
                    event.seq, event.epoch, prev_epoch
                )));
            }
        }
        let author_epoch = epoch_map.get(&event.epoch).ok_or_else(|| {
            CoreError::BackupIntegrityFailed(format!(
                "social event references unknown epoch {}",
                event.epoch
            ))
        })?;
        let decrypted = verify_and_decrypt_event_for_epoch(
            event,
            &social_keys,
            author_epoch,
            expected_prev_hash,
        )?;
        // Pin ONLY after chain, AAD, and signature verification succeed.
        pin.verify_and_advance_social(event)?;
        expected_prev_hash = Some(event.event_hash());
        last_social_epoch = Some(event.epoch);

        if let Some(payload) = decrypted {
            restored_feed_items.push(DecryptedFeedItem {
                seq: event.seq,
                epoch: event.epoch,
                event_hash: event.event_hash(),
                author_pubkey_hash: event.author_pubkey_hash,
                payload,
            });
        }
    }

    // All verification and decryption succeeded — stage inside a sibling directory and move atomically.
    let parent = dest_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let staging_path = parent.join(format!(".ng-restore-{}", Uuid::new_v4()));
    std::fs::create_dir(&staging_path)?;
    let mut staging = TempDirGuard::new(staging_path);

    let mut known_oids = HashSet::new();
    if decoded_packs.is_empty() {
        import_git_objects_bundle(staging.path(), &[], &remote_refs)?;
    } else {
        for (idx, pack_bytes) in decoded_packs.iter().enumerate() {
            let refs = if idx + 1 == decoded_packs.len() {
                &remote_refs
            } else {
                &BTreeMap::new()
            };
            import_git_objects_bundle(staging.path(), pack_bytes, refs)?;
            known_oids.extend(extract_bundle_oids(pack_bytes));
        }
    }

    let (checked_out_ref, checked_out_commit) =
        if let Some(target_ref) = select_default_checkout_ref(&remote_refs) {
            if let Some(branch) = target_ref.strip_prefix("refs/remotes/netground/") {
                point_unborn_head_to_branch(staging.path(), branch)?;
            }
            let commit_oid = checkout_ref_to_worktree(staging.path(), &target_ref)?;
            setup_local_branch_refs_and_head(staging.path(), &remote_refs)?;
            (Some(target_ref), Some(commit_oid))
        } else {
            (None, None)
        };

    let state = LocalRepoState {
        repo_id: archive.repo_id,
        repo_name: repo_name.clone(),
        epochs: archive.epochs,
        pin,
        known_oids,
        latest_manifest: archive.latest_manifest,
        social_events: archive.social_events,
        sync_mode: RepoSyncMode::Server,
    };
    save_repo_state(staging.path(), &state)?;
    if let Some(envelope) = profiles {
        let key = social_keys
            .get(&state.current_epoch()?.epoch)
            .ok_or_else(|| bad_archive("missing profile epoch key"))?;
        let registry = ProfileRegistry::new(staging.path(), &state.epochs)?;
        let snapshot = registry.open_snapshot(&envelope, key)?;
        registry.stage_restored_snapshot(staging.path(), &snapshot)?;
    }

    if dest_existed_empty {
        std::fs::remove_dir(dest_dir)?;
    }
    let final_staging = staging.disarm();
    if let Err(err) = std::fs::rename(&final_staging, dest_dir) {
        let _ = std::fs::remove_dir_all(&final_staging);
        return Err(CoreError::Io(err));
    }

    Ok(RestoredRepoSummary {
        repo_id: archive.repo_id,
        repo_name,
        epoch: state.current_epoch()?.epoch,
        manifest_seq,
        checked_out_ref,
        checked_out_commit,
        restored_feed_items,
    })
}

pub fn check_dest_dir_untouched(dest_dir: &Path) -> Result<bool, CoreError> {
    let meta = match std::fs::symlink_metadata(dest_dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(CoreError::Io(e)),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(CoreError::InvalidArgument(format!(
            "restore destination exists and is not a directory: {}",
            dest_dir.display()
        )));
    }
    if std::fs::read_dir(dest_dir)?.next().is_some() {
        return Err(CoreError::InvalidArgument(format!(
            "restore destination directory is not empty: {}",
            dest_dir.display()
        )));
    }
    Ok(true)
}

pub type EpochKeyMaps = (HashMap<u64, VcsEpochKey>, HashMap<u64, SocialEpochKey>);

/// Unwrap VCS and Social epoch keys across the member's current continuous epoch tenure.
///
/// Always unwraps the latest epoch first (so policy restrictions such as `FreshBaseline` and
/// `FromJoin` apply faithfully), then walks backwards stopping at the first epoch where this
/// KEM key was absent so a member who continuously remained active retains earlier keys across
/// multi-invite `FromJoin` rotations without leaking prior history to newer members.
pub fn unwrap_all_epoch_keys_for_kem(
    epochs: &[EpochBundle],
    recipient_kem: &HybridKemKeypair,
) -> Result<EpochKeyMaps, CoreError> {
    let latest = epochs
        .last()
        .ok_or_else(|| CoreError::Store("repository has no epoch bundles".into()))?;
    let (vcs_latest, soc_latest, vcs_hist, soc_hist) =
        unwrap_epoch_keys_for_member(latest, recipient_kem)?;

    let mut vcs_keys = HashMap::new();
    let mut social_keys = HashMap::new();
    vcs_keys.insert(vcs_latest.epoch, vcs_latest);
    social_keys.insert(soc_latest.epoch, soc_latest);
    for key in vcs_hist {
        vcs_keys.entry(key.epoch).or_insert(key);
    }
    for key in soc_hist {
        social_keys.entry(key.epoch).or_insert(key);
    }

    for earlier in epochs[..epochs.len() - 1].iter().rev() {
        match unwrap_epoch_keys_for_member(earlier, recipient_kem) {
            Ok((vcs_k, soc_k, earlier_vcs_hist, earlier_soc_hist)) => {
                vcs_keys.entry(vcs_k.epoch).or_insert(vcs_k);
                social_keys.entry(soc_k.epoch).or_insert(soc_k);
                for key in earlier_vcs_hist {
                    vcs_keys.entry(key.epoch).or_insert(key);
                }
                for key in earlier_soc_hist {
                    social_keys.entry(key.epoch).or_insert(key);
                }
            }
            Err(ng_crypto::CryptoError::AuthenticationFailed) => break,
            Err(other) => return Err(CoreError::from(other)),
        }
    }

    Ok((vcs_keys, social_keys))
}

/// Defense-in-depth check ensuring every chunk referenced in a [`PackRecord`] exists and carries
/// the exact same epoch number as its owning `PackRecord`.
pub(crate) fn verify_pack_chunk_epochs(
    packs: &[PackRecord],
    chunks: &HashMap<[u8; 32], EncryptedBlobChunk>,
) -> Result<(), CoreError> {
    for pack in packs {
        for chunk_id in &pack.chunk_ids {
            let chunk = chunks
                .get(chunk_id)
                .ok_or_else(|| ng_vcs::VcsError::MissingChunk(hex_encode(chunk_id)))?;
            if chunk.epoch != pack.epoch {
                return Err(CoreError::Vcs(ng_vcs::VcsError::ChunkEpochMismatch {
                    expected: pack.epoch,
                    actual: chunk.epoch,
                }));
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_and_decrypt_manifest_for_epoch(
    manifest: &SignedManifest,
    vcs_keys: &HashMap<u64, VcsEpochKey>,
    author_epoch: &EpochBundle,
) -> Result<ManifestPayload, CoreError> {
    let member = author_epoch
        .members
        .iter()
        .find(|m| m.user_pubkey_hash == manifest.author_pubkey_hash)
        .ok_or_else(|| {
            CoreError::Crypto(ng_crypto::CryptoError::InvalidTransition(
                "manifest author is not an active member in manifest epoch".into(),
            ))
        })?;
    if !matches!(
        member.role,
        ng_crypto::Role::Admin | ng_crypto::Role::Member
    ) {
        return Err(CoreError::Crypto(
            ng_crypto::CryptoError::InvalidTransition(
                "manifest author must have Admin or Member role".into(),
            ),
        ));
    }

    let mut last_err = None;
    for vk in candidate_verifying_keys(member) {
        match verify_and_decrypt_manifest(manifest, vcs_keys, vk) {
            Ok(payload) => return Ok(payload),
            Err(ng_vcs::VcsError::Crypto(ng_crypto::CryptoError::InvalidSignature)) => {
                last_err = Some(ng_vcs::VcsError::Crypto(
                    ng_crypto::CryptoError::InvalidSignature,
                ));
            }
            Err(other) => return Err(CoreError::from(other)),
        }
    }
    Err(CoreError::from(last_err.unwrap_or(
        ng_vcs::VcsError::Crypto(ng_crypto::CryptoError::InvalidSignature),
    )))
}

pub(crate) fn verify_and_decrypt_event_for_epoch(
    event: &SignedSocialEvent,
    social_keys: &HashMap<u64, SocialEpochKey>,
    author_epoch: &EpochBundle,
    expected_prev_hash: Option<[u8; 32]>,
) -> Result<Option<ng_social::SocialEventPayload>, CoreError> {
    let member = author_epoch
        .members
        .iter()
        .find(|m| m.user_pubkey_hash == event.author_pubkey_hash)
        .ok_or_else(|| {
            CoreError::Crypto(ng_crypto::CryptoError::InvalidTransition(
                "social event author is not an active member in event epoch".into(),
            ))
        })?;
    if !matches!(
        member.role,
        ng_crypto::Role::Admin | ng_crypto::Role::Member
    ) {
        return Err(CoreError::Crypto(
            ng_crypto::CryptoError::InvalidTransition(
                "social event author must have Admin or Member role".into(),
            ),
        ));
    }

    let mut last_err = None;
    for vk in candidate_verifying_keys(member) {
        match verify_and_decrypt_event(event, social_keys, vk, expected_prev_hash) {
            Ok(payload) => return Ok(payload),
            Err(ng_social::SocialError::Crypto(ng_crypto::CryptoError::InvalidSignature)) => {
                last_err = Some(ng_social::SocialError::Crypto(
                    ng_crypto::CryptoError::InvalidSignature,
                ));
            }
            Err(other) => return Err(CoreError::from(other)),
        }
    }
    Err(CoreError::from(last_err.unwrap_or(
        ng_social::SocialError::Crypto(ng_crypto::CryptoError::InvalidSignature),
    )))
}

pub(crate) fn select_default_checkout_ref(
    remote_refs: &BTreeMap<String, String>,
) -> Option<String> {
    if remote_refs.contains_key("refs/heads/main") {
        return Some("refs/remotes/netground/main".into());
    }
    if remote_refs.contains_key("refs/heads/master") {
        return Some("refs/remotes/netground/master".into());
    }
    if let Some((name, _)) = remote_refs
        .iter()
        .find(|(k, _)| k.starts_with("refs/heads/"))
    {
        let branch = name.strip_prefix("refs/heads/").expect("prefix checked");
        return Some(format!("refs/remotes/netground/{branch}"));
    }
    remote_refs
        .keys()
        .find(|k| k.starts_with("refs/tags/"))
        .cloned()
}

fn candidate_verifying_keys(member: &MemberEntry) -> impl Iterator<Item = &HybridVerifyingKey> {
    std::iter::once(&member.user_public.signing_vk)
        .chain(member.devices.iter().map(|d| &d.signing_vk))
}

fn verify_member_sig(
    member: &MemberEntry,
    domain: &str,
    msg: &[u8],
    sig: &HybridSignature,
) -> Result<(), ng_crypto::CryptoError> {
    for vk in candidate_verifying_keys(member) {
        if vk.verify(domain, msg, sig).is_ok() {
            return Ok(());
        }
    }
    Err(ng_crypto::CryptoError::InvalidSignature)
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

/// Extract lowercase hex object IDs from a bundle already verified by `import_git_objects_bundle`.
pub(crate) fn extract_bundle_oids(bundle_bytes: &[u8]) -> HashSet<String> {
    const BUNDLE_MAGIC: &[u8; 8] = b"NGOBJ01\0";
    let mut oids = HashSet::new();
    if bundle_bytes.len() < BUNDLE_MAGIC.len() + 4 || &bundle_bytes[..8] != BUNDLE_MAGIC {
        return oids;
    }
    let count =
        u32::from_be_bytes(bundle_bytes[8..12].try_into().expect("4-byte count slice")) as usize;
    let mut pos = BUNDLE_MAGIC.len() + 4;
    for _ in 0..count {
        if pos >= bundle_bytes.len() {
            break;
        }
        let oid_len = bundle_bytes[pos] as usize;
        pos += 1;
        if bundle_bytes.len().saturating_sub(pos) < oid_len + 1 + 8 {
            break;
        }
        let oid_hex = hex_encode(&bundle_bytes[pos..pos + oid_len]);
        pos += oid_len + 1; // skip oid + kind byte
        let Some(len_end) = pos.checked_add(8) else {
            break;
        };
        let data_len_u64 = u64::from_be_bytes(
            bundle_bytes[pos..len_end]
                .try_into()
                .expect("8-byte length slice"),
        );
        let Ok(data_len) = usize::try_from(data_len_u64) else {
            break;
        };
        let Some(next_pos) = len_end.checked_add(data_len) else {
            break;
        };
        if next_pos > bundle_bytes.len() {
            break;
        }
        oids.insert(oid_hex);
        pos = next_pos;
    }
    oids
}

/// If `repo_path`'s `HEAD` is currently unborn, point it symbolically at `refs/heads/<branch>`
/// without creating the branch ref yet so safe checkout creates the right local branch cleanly.
pub(crate) fn point_unborn_head_to_branch(repo_path: &Path, branch: &str) -> Result<(), CoreError> {
    if !is_safe_ref_subpath(branch) {
        return Err(CoreError::Store(format!(
            "invalid branch name for unborn HEAD setup: {branch}"
        )));
    }
    let status = ng_vcs::inspect_repo_status(repo_path)?;
    if status.head_oid.is_some() {
        return Ok(());
    }
    let git_dir = if repo_path.join(".git").is_dir() {
        repo_path.join(".git")
    } else {
        repo_path.to_path_buf()
    };
    write_file_atomic(
        &git_dir.join("HEAD"),
        format!("ref: refs/heads/{branch}\n").as_bytes(),
    )?;
    Ok(())
}

/// Populate local branch refs (`refs/heads/<branch>`) and `HEAD` in a freshly cloned or restored
/// Git repository so developers can immediately commit and push without overwriting existing refs.
pub(crate) fn setup_local_branch_refs_and_head(
    repo_path: &Path,
    remote_refs: &BTreeMap<String, String>,
) -> Result<(), CoreError> {
    let git_dir = if repo_path.join(".git").is_dir() {
        repo_path.join(".git")
    } else {
        repo_path.to_path_buf()
    };

    let mut branches = Vec::new();
    for (ref_name, oid_hex) in remote_refs {
        let Some(branch) = ref_name.strip_prefix("refs/heads/") else {
            continue;
        };
        if !is_safe_ref_subpath(branch)
            || !matches!(oid_hex.len(), 40 | 64)
            || !oid_hex
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err(CoreError::Store(format!(
                "invalid branch ref entry during local setup: {ref_name}"
            )));
        }
        let target = git_dir.join("refs").join("heads").join(branch);
        if !target.exists() {
            write_file_atomic(&target, format!("{oid_hex}\n").as_bytes())?;
        }
        branches.push(branch.to_owned());
    }

    if let Some(default_branch) = branches
        .iter()
        .find(|b| b.as_str() == "main")
        .or_else(|| branches.iter().find(|b| b.as_str() == "master"))
        .or_else(|| branches.first())
    {
        write_file_atomic(
            &git_dir.join("HEAD"),
            format!("ref: refs/heads/{default_branch}\n").as_bytes(),
        )?;
    }

    Ok(())
}

fn is_safe_ref_subpath(branch: &str) -> bool {
    !branch.is_empty()
        && !branch.contains('\0')
        && !branch.contains('\\')
        && !branch.contains(':')
        && branch
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// V2 wraps a signed, canonical P2P journal. Record bodies are opaque here
/// to keep the dependency direction ng-p2p -> ng-core. ng-p2p verifies each
/// record and reconstructs its signed pages before publishing a restore.
pub const COLD_BACKUP_V2_MAGIC: &[u8; 8] = b"NGBAK002";
pub const COLD_BACKUP_V2_LIMIT: usize = 512 * 1024 * 1024;
const V2_DOMAIN: &str = "netground-v2-p2p-cold-backup";

struct BoundedWriter {
    buf: Vec<u8>,
    limit: usize,
}

impl std::io::Write for BoundedWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if self
            .buf
            .len()
            .checked_add(data.len())
            .is_none_or(|n| n > self.limit)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "archive exceeds size limit",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
pub struct ColdBackupArchiveV2 {
    pub version: u8,
    pub repo_id: Uuid,
    pub epochs: Vec<EpochBundle>,
    pub exporter: [u8; 32],
    pub device_id: Uuid,
    pub journal: Vec<ArchivedRecord>,
    pub chunks: BTreeMap<[u8; 32], EncryptedBlobChunk>,
}
#[derive(Serialize, Deserialize)]
pub enum ArchivedRecord {
    Epoch(u64),
    Control(Vec<u8>),
    BlobPage {
        header: Vec<u8>,
        hashes: Vec<[u8; 32]>,
    },
    Profiles(EncryptedEnvelope),
}
fn bad_archive(reason: impl ToString) -> CoreError {
    CoreError::BackupIntegrityFailed(reason.to_string())
}
impl ColdBackupArchiveV2 {
    fn signer(&self) -> Result<&HybridVerifyingKey, CoreError> {
        if self.version != 2 {
            return Err(bad_archive("unsupported archive version"));
        }
        crate::store::verify_epoch_chain(self.repo_id, &[], &self.epochs)?;
        let epoch = self
            .epochs
            .last()
            .ok_or_else(|| bad_archive("missing epochs"))?;
        epoch
            .members
            .iter()
            .find(|m| m.user_pubkey_hash == self.exporter)
            .and_then(|m| m.devices.iter().find(|d| d.device_id == self.device_id))
            .map(|d| &d.signing_vk)
            .ok_or(CoreError::NotAuthorizedInBackup)
    }
    pub fn write(&self, path: &Path, key: &HybridSigningKeypair) -> Result<(), CoreError> {
        self.write_with_limit(path, key, COLD_BACKUP_V2_LIMIT)
    }
    pub fn write_with_limit(
        &self,
        path: &Path,
        key: &HybridSigningKeypair,
        limit: usize,
    ) -> Result<(), CoreError> {
        if COLD_BACKUP_V2_MAGIC.len() > limit {
            return Err(bad_archive("archive exceeds size limit"));
        }
        let mut writer = BoundedWriter {
            buf: COLD_BACKUP_V2_MAGIC.to_vec(),
            limit,
        };
        postcard::to_io(self, &mut writer).map_err(bad_archive)?;
        let sig = key.sign(V2_DOMAIN, &writer.buf);
        self.signer()?.verify(V2_DOMAIN, &writer.buf, &sig)?;
        postcard::to_io(&sig, &mut writer).map_err(bad_archive)?;
        crate::store::write_file_atomic_with_mode(path, &writer.buf, Some(0o600))
    }
    pub fn read(path: &Path) -> Result<Self, CoreError> {
        Self::read_with_limit(path, COLD_BACKUP_V2_LIMIT)
    }
    pub fn read_with_limit(path: &Path, limit: usize) -> Result<Self, CoreError> {
        use std::io::Read;
        let mut bytes = vec![];
        std::fs::File::open(path)?
            .take(limit.saturating_add(1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.len() > limit {
            return Err(bad_archive("archive exceeds size limit"));
        }
        if !bytes.starts_with(COLD_BACKUP_V2_MAGIC) {
            return Err(bad_archive("invalid v2 header"));
        }
        let (archive, tail) =
            postcard::take_from_bytes::<Self>(&bytes[COLD_BACKUP_V2_MAGIC.len()..])
                .map_err(bad_archive)?;
        let (sig, extra) =
            postcard::take_from_bytes::<HybridSignature>(tail).map_err(bad_archive)?;
        if !extra.is_empty() {
            return Err(bad_archive("trailing archive bytes"));
        }
        archive
            .signer()?
            .verify(V2_DOMAIN, &bytes[..bytes.len() - tail.len()], &sig)?;
        Ok(archive)
    }
}
