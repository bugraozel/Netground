//! Cryptographically isolated private team channels with admin-signed epoch key rotation.

use core::fmt;
use std::collections::HashSet;

use rand::RngExt;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::envelope::{
    open_envelope, seal_envelope, unwrap_secret, wrap_secret_for_recipient, AadContext,
    EncryptedEnvelope, ObjectType, WrappedKeySlot,
};
use crate::epoch::SocialHistoryPolicy;
use crate::hybrid_kem::HybridKemKeypair;
use crate::hybrid_sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use crate::membership::{EpochBundle, MemberEntry, Role};
use crate::{CryptoError, PROTOCOL_VERSION};

/// Hybrid signature domain separator for [`ChannelEpochBundle`] transitions.
pub const CHANNEL_EPOCH_SIG_DOMAIN: &str = "netground-v1-channel-epoch";
/// Maximum byte length of a private channel ID (including the `priv-` prefix).
pub const MAX_PRIVATE_CHANNEL_ID_LEN: usize = 64;
/// Maximum character length of a private channel title.
pub const MAX_PRIVATE_CHANNEL_TITLE_CHARS: usize = 64;
/// Maximum character length of a private channel topic.
pub const MAX_PRIVATE_CHANNEL_TOPIC_CHARS: usize = 240;

const CHANNEL_EPOCH_HASH_PREFIX: &[u8] = b"netground-v1-channel-epoch-hash\0";
const CHANNEL_META_ENC_LABEL: &[u8] = b"netground-v1-channel-meta-enc\0";
const CHANNEL_MSG_ENC_LABEL: &[u8] = b"netground-v1-channel-msg-enc\0";
const CHANNEL_HISTORY_ENC_LABEL: &[u8] = b"netground-v1-channel-history-enc\0";

/// Root epoch key for a single private channel epoch (`CHANNEL_REK_{c,e}`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ChannelEpochKey {
    pub channel_epoch: u64,
    secret: [u8; 32],
}

impl ChannelEpochKey {
    /// Generate a fresh random private channel epoch key using the OS-seeded CSPRNG.
    pub fn generate(channel_epoch: u64) -> Self {
        let mut secret = [0u8; 32];
        rand::rng().fill(&mut secret);
        Self {
            channel_epoch,
            secret,
        }
    }

    /// Construct a private channel epoch key from an explicit epoch number and 32-byte secret.
    pub fn from_secret(channel_epoch: u64, secret: [u8; 32]) -> Self {
        Self {
            channel_epoch,
            secret,
        }
    }

    /// Borrow the raw 32-byte secret (e.g., for wrapping in a [`WrappedKeySlot`]).
    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Derive the domain-separated key for encrypting private channel title/topic metadata.
    pub fn metadata_key(&self, repo_id: Uuid, channel_id: &str) -> [u8; 32] {
        derive_channel_domain_key(&self.secret, CHANNEL_META_ENC_LABEL, repo_id, channel_id)
    }

    /// Derive the domain-separated key for encrypting private channel messages.
    pub fn message_key(&self, repo_id: Uuid, channel_id: &str) -> [u8; 32] {
        derive_channel_domain_key(&self.secret, CHANNEL_MSG_ENC_LABEL, repo_id, channel_id)
    }
}

impl fmt::Debug for ChannelEpochKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChannelEpochKey")
            .field("channel_epoch", &self.channel_epoch)
            .finish_non_exhaustive()
    }
}

/// Encrypted display metadata sealed inside each [`ChannelEpochBundle`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateChannelMetadata {
    pub title: String,
    pub topic: String,
}

/// Signed, hash-chained private channel membership and key-wrapping bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelEpochBundle {
    pub repo_id: Uuid,
    pub channel_id: String,
    pub channel_epoch: u64,
    pub prev_channel_transition_hash: Option<[u8; 32]>,
    pub project_epoch_ref: u64,
    pub history_policy: SocialHistoryPolicy,
    pub members: Vec<[u8; 32]>,
    pub channel_key_slots: Vec<WrappedKeySlot>,
    pub channel_history_key_slots: Vec<WrappedKeySlot>,
    pub encrypted_history_bag: Option<EncryptedEnvelope>,
    pub encrypted_metadata: EncryptedEnvelope,
    pub author_pubkey_hash: [u8; 32],
    pub signature: HybridSignature,
}

#[derive(Serialize)]
struct ChannelEpochBundleSignable<'a> {
    object_type: ObjectType,
    repo_id: Uuid,
    channel_id: &'a str,
    channel_epoch: u64,
    prev_channel_transition_hash: Option<[u8; 32]>,
    project_epoch_ref: u64,
    history_policy: SocialHistoryPolicy,
    members: &'a [[u8; 32]],
    channel_key_slots: &'a [WrappedKeySlot],
    channel_history_key_slots: &'a [WrappedKeySlot],
    encrypted_history_bag: &'a Option<EncryptedEnvelope>,
    encrypted_metadata: &'a EncryptedEnvelope,
    author_pubkey_hash: [u8; 32],
}

impl ChannelEpochBundle {
    /// Compute the canonical domain-separated BLAKE3 hash of this signed channel transition.
    pub fn transition_hash(&self) -> [u8; 32] {
        let encoded =
            postcard::to_stdvec(self).expect("ChannelEpochBundle serialization is infallible");
        let mut hasher = blake3::Hasher::new();
        hasher.update(CHANNEL_EPOCH_HASH_PREFIX);
        hasher.update(&(encoded.len() as u64).to_be_bytes());
        hasher.update(&encoded);
        *hasher.finalize().as_bytes()
    }

    fn signable_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let signable = ChannelEpochBundleSignable {
            object_type: ObjectType::ChannelEpochBundle,
            repo_id: self.repo_id,
            channel_id: &self.channel_id,
            channel_epoch: self.channel_epoch,
            prev_channel_transition_hash: self.prev_channel_transition_hash,
            project_epoch_ref: self.project_epoch_ref,
            history_policy: self.history_policy,
            members: &self.members,
            channel_key_slots: &self.channel_key_slots,
            channel_history_key_slots: &self.channel_history_key_slots,
            encrypted_history_bag: &self.encrypted_history_bag,
            encrypted_metadata: &self.encrypted_metadata,
            author_pubkey_hash: self.author_pubkey_hash,
        };
        postcard::to_stdvec(&signable).map_err(|e| CryptoError::Serialization(e.to_string()))
    }
}

fn derive_channel_domain_key(
    secret: &[u8; 32],
    label: &[u8],
    repo_id: Uuid,
    channel_id: &str,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(secret);
    hasher.update(label);
    hasher.update(repo_id.as_bytes());
    hasher.update(&(channel_id.len() as u64).to_be_bytes());
    hasher.update(channel_id.as_bytes());
    *hasher.finalize().as_bytes()
}

fn derive_history_bag_key(secret: &[u8; 32], repo_id: Uuid, channel_id: &str) -> [u8; 32] {
    derive_channel_domain_key(secret, CHANNEL_HISTORY_ENC_LABEL, repo_id, channel_id)
}

fn channel_meta_aad(repo_id: Uuid, channel_epoch: u64) -> AadContext {
    AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id,
        epoch: channel_epoch,
        object_type: ObjectType::ChannelEpochBundle,
    }
}

fn channel_history_aad(repo_id: Uuid, channel_epoch: u64) -> AadContext {
    AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id,
        epoch: channel_epoch,
        object_type: ObjectType::ChannelHistoryBag,
    }
}

fn channel_msg_aad(repo_id: Uuid, channel_epoch: u64) -> AadContext {
    AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id,
        epoch: channel_epoch,
        object_type: ObjectType::ChannelMessage,
    }
}

fn keybag_aad(repo_id: Uuid, channel_epoch: u64) -> AadContext {
    AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id,
        epoch: channel_epoch,
        object_type: ObjectType::KeyBag,
    }
}

fn has_forbidden_chars(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
}

/// Validate a private channel ID (`priv-` prefix, ASCII slug, max 64 bytes).
pub fn validate_private_channel_id(channel_id: &str) -> Result<(), CryptoError> {
    if !channel_id.starts_with("priv-")
        || channel_id.len() <= "priv-".len()
        || channel_id.len() > MAX_PRIVATE_CHANNEL_ID_LEN
        || !channel_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        return Err(CryptoError::InvalidTransition(
            "invalid private channel id".into(),
        ));
    }
    Ok(())
}

fn validate_metadata(meta: &PrivateChannelMetadata) -> Result<(), CryptoError> {
    if meta.title.is_empty()
        || meta.title != meta.title.trim()
        || meta.title.chars().count() > MAX_PRIVATE_CHANNEL_TITLE_CHARS
        || has_forbidden_chars(&meta.title)
    {
        return Err(CryptoError::InvalidTransition(
            "invalid private channel title".into(),
        ));
    }
    if meta.topic != meta.topic.trim()
        || meta.topic.chars().count() > MAX_PRIVATE_CHANNEL_TOPIC_CHARS
        || has_forbidden_chars(&meta.topic)
    {
        return Err(CryptoError::InvalidTransition(
            "invalid private channel topic".into(),
        ));
    }
    Ok(())
}

fn find_verified_admin<'a>(
    project_epoch: &'a EpochBundle,
    author_pubkey_hash: &[u8; 32],
) -> Result<&'a MemberEntry, CryptoError> {
    let entry = project_epoch
        .members
        .iter()
        .find(|m| &m.user_pubkey_hash == author_pubkey_hash)
        .ok_or_else(|| CryptoError::InvalidTransition("author is not a project member".into()))?;
    if entry.role != Role::Admin {
        return Err(CryptoError::InvalidTransition(
            "author must have Admin role".into(),
        ));
    }
    if entry.user_public.pubkey_hash() != entry.user_pubkey_hash {
        return Err(CryptoError::InvalidTransition(
            "author user_pubkey_hash mismatch".into(),
        ));
    }
    Ok(entry)
}

fn signer_matches_member(member: &MemberEntry, signer_vk: &HybridVerifyingKey) -> bool {
    member.user_public.signing_vk == *signer_vk
        || member.devices.iter().any(|d| d.signing_vk == *signer_vk)
}

fn verify_admin_signature(
    admin: &MemberEntry,
    payload: &[u8],
    sig: &HybridSignature,
) -> Result<(), CryptoError> {
    if admin
        .user_public
        .signing_vk
        .verify(CHANNEL_EPOCH_SIG_DOMAIN, payload, sig)
        .is_ok()
    {
        return Ok(());
    }
    for dev in &admin.devices {
        if dev
            .signing_vk
            .verify(CHANNEL_EPOCH_SIG_DOMAIN, payload, sig)
            .is_ok()
        {
            return Ok(());
        }
    }
    Err(CryptoError::InvalidSignature)
}

type ValidatedMembers = (Vec<[u8; 32]>, HashSet<[u8; 32]>);

fn normalize_and_validate_members(
    members: &[[u8; 32]],
    project_epoch: &EpochBundle,
    require_sorted: bool,
) -> Result<ValidatedMembers, CryptoError> {
    if members.is_empty() {
        return Err(CryptoError::InvalidTransition(
            "private channel member list must not be empty".into(),
        ));
    }

    let mut normalized = members.to_vec();
    if require_sorted {
        if !normalized.windows(2).all(|w| w[0] < w[1]) {
            return Err(CryptoError::InvalidTransition(
                "private channel members must be strictly sorted and unique".into(),
            ));
        }
    } else {
        normalized.sort_unstable();
        normalized.dedup();
    }

    let mut has_admin = false;
    let mut allowed_kem_hashes = HashSet::new();
    for hash in &normalized {
        let entry = project_epoch
            .members
            .iter()
            .find(|m| &m.user_pubkey_hash == hash)
            .ok_or_else(|| {
                CryptoError::InvalidTransition(
                    "private channel member is not an active project member".into(),
                )
            })?;
        if entry.user_public.pubkey_hash() != entry.user_pubkey_hash {
            return Err(CryptoError::InvalidTransition(
                "project member user_pubkey_hash mismatch".into(),
            ));
        }
        if entry.role == Role::Admin {
            has_admin = true;
        }
        allowed_kem_hashes.insert(entry.user_public.recovery_kem_pk.key_hash());
        for dev in &entry.devices {
            allowed_kem_hashes.insert(dev.kem_pk.key_hash());
        }
    }

    if !has_admin {
        return Err(CryptoError::InvalidTransition(
            "private channel must retain at least one Admin".into(),
        ));
    }

    Ok((normalized, allowed_kem_hashes))
}

fn wrap_secret_for_channel_members(
    repo_id: Uuid,
    channel_epoch: u64,
    member_hashes: &[[u8; 32]],
    project_epoch: &EpochBundle,
    secret: &[u8; 32],
) -> Result<Vec<WrappedKeySlot>, CryptoError> {
    let mut seen_kem_hashes = HashSet::new();
    let mut slots = Vec::new();
    for hash in member_hashes {
        let Some(entry) = project_epoch
            .members
            .iter()
            .find(|m| &m.user_pubkey_hash == hash)
        else {
            continue;
        };
        let recovery_hash = entry.user_public.recovery_kem_pk.key_hash();
        if seen_kem_hashes.insert(recovery_hash) {
            slots.push(wrap_secret_for_recipient(
                repo_id,
                channel_epoch,
                &entry.user_public.recovery_kem_pk,
                secret,
            )?);
        }
        for dev in &entry.devices {
            let dev_hash = dev.kem_pk.key_hash();
            if seen_kem_hashes.insert(dev_hash) {
                slots.push(wrap_secret_for_recipient(
                    repo_id,
                    channel_epoch,
                    &dev.kem_pk,
                    secret,
                )?);
            }
        }
    }
    Ok(slots)
}

fn validate_exact_slots(
    slots: &[WrappedKeySlot],
    allowed_kem_hashes: &HashSet<[u8; 32]>,
    expected_aad: &AadContext,
) -> Result<(), CryptoError> {
    let mut seen = HashSet::with_capacity(slots.len());
    for slot in slots {
        if slot.wrapped_key.aad != *expected_aad {
            return Err(CryptoError::InvalidTransition(
                "channel wrapped key slot AAD mismatch".into(),
            ));
        }
        if !allowed_kem_hashes.contains(&slot.recipient_key_hash) {
            return Err(CryptoError::InvalidTransition(
                "channel wrapped key slot targets unauthorized KEM key".into(),
            ));
        }
        if !seen.insert(slot.recipient_key_hash) {
            return Err(CryptoError::InvalidTransition(
                "duplicate recipient_key_hash in channel key slots".into(),
            ));
        }
    }
    if seen.len() != allowed_kem_hashes.len() {
        return Err(CryptoError::InvalidTransition(
            "channel key slots missing one or more member KEM keys".into(),
        ));
    }
    Ok(())
}

/// Create and admin-sign epoch 0 for a new cryptographically isolated private channel.
#[allow(clippy::too_many_arguments)]
pub fn create_private_channel_epoch(
    project_epoch: &EpochBundle,
    channel_id: &str,
    history_policy: SocialHistoryPolicy,
    member_hashes: &[[u8; 32]],
    metadata: &PrivateChannelMetadata,
    admin_signer: &HybridSigningKeypair,
    admin_pubkey_hash: [u8; 32],
) -> Result<(ChannelEpochBundle, ChannelEpochKey), CryptoError> {
    validate_private_channel_id(channel_id)?;
    let clean_meta = PrivateChannelMetadata {
        title: metadata.title.trim().to_owned(),
        topic: metadata.topic.trim().to_owned(),
    };
    validate_metadata(&clean_meta)?;

    let admin = find_verified_admin(project_epoch, &admin_pubkey_hash)?;
    if !signer_matches_member(admin, admin_signer.verifying_key()) {
        return Err(CryptoError::InvalidSignature);
    }

    let (members, _) = normalize_and_validate_members(member_hashes, project_epoch, false)?;
    let channel_epoch = 0;
    let key = ChannelEpochKey::generate(channel_epoch);
    let channel_key_slots = wrap_secret_for_channel_members(
        project_epoch.repo_id,
        channel_epoch,
        &members,
        project_epoch,
        key.secret_bytes(),
    )?;

    let meta_bytes = Zeroizing::new(
        postcard::to_stdvec(&clean_meta).map_err(|e| CryptoError::Serialization(e.to_string()))?,
    );
    let meta_key = Zeroizing::new(key.metadata_key(project_epoch.repo_id, channel_id));
    let encrypted_metadata = seal_envelope(
        &meta_key,
        channel_meta_aad(project_epoch.repo_id, channel_epoch),
        &meta_bytes,
    )?;

    let signable = ChannelEpochBundleSignable {
        object_type: ObjectType::ChannelEpochBundle,
        repo_id: project_epoch.repo_id,
        channel_id,
        channel_epoch,
        prev_channel_transition_hash: None,
        project_epoch_ref: project_epoch.epoch,
        history_policy,
        members: &members,
        channel_key_slots: &channel_key_slots,
        channel_history_key_slots: &[],
        encrypted_history_bag: &None,
        encrypted_metadata: &encrypted_metadata,
        author_pubkey_hash: admin_pubkey_hash,
    };
    let signable_bytes =
        postcard::to_stdvec(&signable).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    let signature = admin_signer.sign(CHANNEL_EPOCH_SIG_DOMAIN, &signable_bytes);

    let bundle = ChannelEpochBundle {
        repo_id: project_epoch.repo_id,
        channel_id: channel_id.to_owned(),
        channel_epoch,
        prev_channel_transition_hash: None,
        project_epoch_ref: project_epoch.epoch,
        history_policy,
        members,
        channel_key_slots,
        channel_history_key_slots: Vec::new(),
        encrypted_history_bag: None,
        encrypted_metadata,
        author_pubkey_hash: admin_pubkey_hash,
        signature,
    };

    Ok((bundle, key))
}

/// Rotate an existing private channel to `prev.channel_epoch + 1` with a fresh key.
#[allow(clippy::too_many_arguments)]
pub fn rotate_private_channel_epoch(
    prev: &ChannelEpochBundle,
    prev_history: &[ChannelEpochKey],
    project_epoch: &EpochBundle,
    new_member_hashes: &[[u8; 32]],
    metadata: &PrivateChannelMetadata,
    admin_signer: &HybridSigningKeypair,
    admin_pubkey_hash: [u8; 32],
) -> Result<(ChannelEpochBundle, ChannelEpochKey), CryptoError> {
    if prev.repo_id != project_epoch.repo_id {
        return Err(CryptoError::InvalidTransition(
            "project epoch repo_id mismatch".into(),
        ));
    }
    if project_epoch.epoch < prev.project_epoch_ref {
        return Err(CryptoError::InvalidTransition(
            "project_epoch_ref cannot move backwards".into(),
        ));
    }
    validate_private_channel_id(&prev.channel_id)?;
    let clean_meta = PrivateChannelMetadata {
        title: metadata.title.trim().to_owned(),
        topic: metadata.topic.trim().to_owned(),
    };
    validate_metadata(&clean_meta)?;

    let admin = find_verified_admin(project_epoch, &admin_pubkey_hash)?;
    if !signer_matches_member(admin, admin_signer.verifying_key()) {
        return Err(CryptoError::InvalidSignature);
    }

    let next_epoch = prev
        .channel_epoch
        .checked_add(1)
        .ok_or_else(|| CryptoError::InvalidTransition("channel epoch overflow".into()))?;
    let (members, _) = normalize_and_validate_members(new_member_hashes, project_epoch, false)?;
    let key = ChannelEpochKey::generate(next_epoch);
    let channel_key_slots = wrap_secret_for_channel_members(
        project_epoch.repo_id,
        next_epoch,
        &members,
        project_epoch,
        key.secret_bytes(),
    )?;

    let (channel_history_key_slots, encrypted_history_bag) = match prev.history_policy {
        SocialHistoryPolicy::FromJoin => (Vec::new(), None),
        SocialHistoryPolicy::Full if !prev_history.is_empty() => {
            let mut raw_hist_key = Zeroizing::new([0u8; 32]);
            rand::rng().fill(&mut *raw_hist_key);
            let slots = wrap_secret_for_channel_members(
                project_epoch.repo_id,
                next_epoch,
                &members,
                project_epoch,
                &raw_hist_key,
            )?;
            let hist_enc_key = Zeroizing::new(derive_history_bag_key(
                &raw_hist_key,
                project_epoch.repo_id,
                &prev.channel_id,
            ));
            let encoded = Zeroizing::new(
                postcard::to_stdvec(prev_history)
                    .map_err(|e| CryptoError::Serialization(e.to_string()))?,
            );
            let bag = seal_envelope(
                &hist_enc_key,
                channel_history_aad(project_epoch.repo_id, next_epoch),
                &encoded,
            )?;
            (slots, Some(bag))
        }
        SocialHistoryPolicy::Full => (Vec::new(), None),
    };

    let meta_bytes = Zeroizing::new(
        postcard::to_stdvec(&clean_meta).map_err(|e| CryptoError::Serialization(e.to_string()))?,
    );
    let meta_key = Zeroizing::new(key.metadata_key(project_epoch.repo_id, &prev.channel_id));
    let encrypted_metadata = seal_envelope(
        &meta_key,
        channel_meta_aad(project_epoch.repo_id, next_epoch),
        &meta_bytes,
    )?;

    let prev_hash = Some(prev.transition_hash());
    let signable = ChannelEpochBundleSignable {
        object_type: ObjectType::ChannelEpochBundle,
        repo_id: project_epoch.repo_id,
        channel_id: &prev.channel_id,
        channel_epoch: next_epoch,
        prev_channel_transition_hash: prev_hash,
        project_epoch_ref: project_epoch.epoch,
        history_policy: prev.history_policy,
        members: &members,
        channel_key_slots: &channel_key_slots,
        channel_history_key_slots: &channel_history_key_slots,
        encrypted_history_bag: &encrypted_history_bag,
        encrypted_metadata: &encrypted_metadata,
        author_pubkey_hash: admin_pubkey_hash,
    };
    let signable_bytes =
        postcard::to_stdvec(&signable).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    let signature = admin_signer.sign(CHANNEL_EPOCH_SIG_DOMAIN, &signable_bytes);

    let bundle = ChannelEpochBundle {
        repo_id: project_epoch.repo_id,
        channel_id: prev.channel_id.clone(),
        channel_epoch: next_epoch,
        prev_channel_transition_hash: prev_hash,
        project_epoch_ref: project_epoch.epoch,
        history_policy: prev.history_policy,
        members,
        channel_key_slots,
        channel_history_key_slots,
        encrypted_history_bag,
        encrypted_metadata,
        author_pubkey_hash: admin_pubkey_hash,
        signature,
    };

    Ok((bundle, key))
}

/// Verify structural invariants, chain linkage, recipient slot coverage, admin authorization,
/// and the hybrid PQC signature of a [`ChannelEpochBundle`].
pub fn verify_channel_epoch_bundle(
    bundle: &ChannelEpochBundle,
    prev: Option<&ChannelEpochBundle>,
    project_epoch: &EpochBundle,
) -> Result<(), CryptoError> {
    validate_private_channel_id(&bundle.channel_id)?;
    if bundle.repo_id != project_epoch.repo_id {
        return Err(CryptoError::InvalidTransition(
            "channel bundle repo_id mismatch".into(),
        ));
    }
    if bundle.project_epoch_ref != project_epoch.epoch {
        return Err(CryptoError::InvalidTransition(
            "channel bundle project_epoch_ref mismatch".into(),
        ));
    }

    if bundle.channel_epoch == 0 {
        if prev.is_some() || bundle.prev_channel_transition_hash.is_some() {
            return Err(CryptoError::InvalidTransition(
                "channel epoch 0 must not have a predecessor".into(),
            ));
        }
    } else {
        let prev = prev.ok_or_else(|| {
            CryptoError::InvalidTransition("missing previous channel epoch bundle".into())
        })?;
        if prev.repo_id != bundle.repo_id || prev.channel_id != bundle.channel_id {
            return Err(CryptoError::InvalidTransition(
                "channel epoch chain repo_id/channel_id mismatch".into(),
            ));
        }
        let expected_epoch = prev
            .channel_epoch
            .checked_add(1)
            .ok_or_else(|| CryptoError::InvalidTransition("channel epoch overflow".into()))?;
        if bundle.channel_epoch != expected_epoch {
            return Err(CryptoError::InvalidTransition(
                "channel_epoch must equal previous + 1".into(),
            ));
        }
        if bundle.prev_channel_transition_hash != Some(prev.transition_hash()) {
            return Err(CryptoError::InvalidTransition(
                "prev_channel_transition_hash mismatch".into(),
            ));
        }
        if bundle.project_epoch_ref < prev.project_epoch_ref {
            return Err(CryptoError::InvalidTransition(
                "project_epoch_ref cannot move backwards".into(),
            ));
        }
        if bundle.history_policy != prev.history_policy {
            return Err(CryptoError::InvalidTransition(
                "channel history_policy cannot change across epochs".into(),
            ));
        }
    }

    let (_, allowed_kem_hashes) =
        normalize_and_validate_members(&bundle.members, project_epoch, true)?;
    let expected_keybag_aad = keybag_aad(bundle.repo_id, bundle.channel_epoch);
    validate_exact_slots(
        &bundle.channel_key_slots,
        &allowed_kem_hashes,
        &expected_keybag_aad,
    )?;

    if bundle.encrypted_metadata.aad != channel_meta_aad(bundle.repo_id, bundle.channel_epoch) {
        return Err(CryptoError::InvalidTransition(
            "encrypted_metadata AAD mismatch".into(),
        ));
    }

    match &bundle.encrypted_history_bag {
        Some(env) => {
            if bundle.history_policy == SocialHistoryPolicy::FromJoin {
                return Err(CryptoError::InvalidTransition(
                    "FromJoin private channel must not carry encrypted_history_bag".into(),
                ));
            }
            if env.aad != channel_history_aad(bundle.repo_id, bundle.channel_epoch) {
                return Err(CryptoError::InvalidTransition(
                    "encrypted_history_bag AAD mismatch".into(),
                ));
            }
            validate_exact_slots(
                &bundle.channel_history_key_slots,
                &allowed_kem_hashes,
                &expected_keybag_aad,
            )?;
        }
        None => {
            if !bundle.channel_history_key_slots.is_empty() {
                return Err(CryptoError::InvalidTransition(
                    "channel_history_key_slots present without encrypted_history_bag".into(),
                ));
            }
        }
    }

    let admin = find_verified_admin(project_epoch, &bundle.author_pubkey_hash)?;
    let signable_bytes = bundle.signable_bytes()?;
    verify_admin_signature(admin, &signable_bytes, &bundle.signature)
}

/// Unwrap the current [`ChannelEpochKey`] and any authorized historical channel keys.
pub fn unwrap_channel_epoch_keys(
    bundle: &ChannelEpochBundle,
    recipient_kem: &HybridKemKeypair,
) -> Result<(ChannelEpochKey, Vec<ChannelEpochKey>), CryptoError> {
    let recipient_hash = recipient_kem.public_key().key_hash();
    let slot = bundle
        .channel_key_slots
        .iter()
        .find(|s| s.recipient_key_hash == recipient_hash)
        .ok_or(CryptoError::AuthenticationFailed)?;
    let secret = Zeroizing::new(unwrap_secret(
        bundle.repo_id,
        bundle.channel_epoch,
        recipient_kem,
        slot,
    )?);
    let key = ChannelEpochKey::from_secret(bundle.channel_epoch, *secret);

    let history = match &bundle.encrypted_history_bag {
        Some(env) => match bundle
            .channel_history_key_slots
            .iter()
            .find(|s| s.recipient_key_hash == recipient_hash)
        {
            Some(hist_slot) => {
                let raw_hist_key = Zeroizing::new(unwrap_secret(
                    bundle.repo_id,
                    bundle.channel_epoch,
                    recipient_kem,
                    hist_slot,
                )?);
                let hist_enc_key = Zeroizing::new(derive_history_bag_key(
                    &raw_hist_key,
                    bundle.repo_id,
                    &bundle.channel_id,
                ));
                let plaintext = Zeroizing::new(open_envelope(
                    &hist_enc_key,
                    &channel_history_aad(bundle.repo_id, bundle.channel_epoch),
                    env,
                )?);
                postcard::from_bytes(&plaintext)
                    .map_err(|e| CryptoError::Serialization(e.to_string()))?
            }
            None => Vec::new(),
        },
        None => Vec::new(),
    };

    Ok((key, history))
}

/// Decrypt and validate the private channel's title and topic metadata.
pub fn open_private_channel_metadata(
    bundle: &ChannelEpochBundle,
    key: &ChannelEpochKey,
) -> Result<PrivateChannelMetadata, CryptoError> {
    if key.channel_epoch != bundle.channel_epoch {
        return Err(CryptoError::AuthenticationFailed);
    }
    let meta_key = Zeroizing::new(key.metadata_key(bundle.repo_id, &bundle.channel_id));
    let plaintext = Zeroizing::new(open_envelope(
        &meta_key,
        &channel_meta_aad(bundle.repo_id, bundle.channel_epoch),
        &bundle.encrypted_metadata,
    )?);
    let meta: PrivateChannelMetadata =
        postcard::from_bytes(&plaintext).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    validate_metadata(&meta)?;
    Ok(meta)
}

/// Encrypt a private channel message under `key.message_key(repo_id, channel_id)`.
pub fn seal_private_channel_message(
    repo_id: Uuid,
    channel_id: &str,
    key: &ChannelEpochKey,
    plaintext: &[u8],
) -> Result<EncryptedEnvelope, CryptoError> {
    validate_private_channel_id(channel_id)?;
    let msg_key = Zeroizing::new(key.message_key(repo_id, channel_id));
    seal_envelope(
        &msg_key,
        channel_msg_aad(repo_id, key.channel_epoch),
        plaintext,
    )
}

/// Authenticate and decrypt a private channel message under `key.message_key(repo_id, channel_id)`.
pub fn open_private_channel_message(
    repo_id: Uuid,
    channel_id: &str,
    key: &ChannelEpochKey,
    env: &EncryptedEnvelope,
) -> Result<Vec<u8>, CryptoError> {
    validate_private_channel_id(channel_id)?;
    let msg_key = Zeroizing::new(key.message_key(repo_id, channel_id));
    open_envelope(&msg_key, &channel_msg_aad(repo_id, key.channel_epoch), env)
}
