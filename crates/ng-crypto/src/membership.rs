//! Signed epoch transitions, repository roles, revocation, and policy-scoped history keybags.

use crate::envelope::{
    open_envelope, seal_envelope, unwrap_secret, wrap_secret_for_recipient, AadContext,
    EncryptedEnvelope, ObjectType, WrappedKeySlot,
};
use crate::epoch::{CodeHistoryPolicy, SocialEpochKey, SocialHistoryPolicy, VcsEpochKey};
use crate::hybrid_kem::HybridKemKeypair;
use crate::hybrid_sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use crate::identity::{DeviceIdentity, DevicePublicBundle, UserPublicBundle, UserRootIdentity};
use crate::{CryptoError, PROTOCOL_VERSION};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Domain separation label for hybrid PQC signatures over [`EpochBundle`] transitions.
pub const EPOCH_TRANSITION_SIG_DOMAIN: &str = "netground-v1-epoch-transition";

const EPOCH_TRANSITION_HASH_PREFIX: &[u8] = b"netground-v1-epoch-transition-hash\0";
const VCS_HISTORY_ENC_LABEL: &[u8] = b"ng-v1-vcs-history-enc";

/// Authorization role assigned to a repository member within an [`EpochBundle`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    Admin,
    Member,
    ReadOnly,
    Moderator,
}

impl Role {
    pub fn can_write(self) -> bool {
        self != Self::ReadOnly
    }

    pub fn can_moderate(self) -> bool {
        matches!(self, Self::Admin | Self::Moderator)
    }
}

/// Public member record authorized for a repository epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberEntry {
    pub user_pubkey_hash: [u8; 32],
    pub role: Role,
    pub user_public: UserPublicBundle,
    pub devices: Vec<DevicePublicBundle>,
}

impl MemberEntry {
    /// Construct a member entry from a user root identity, one initial device, and a role.
    pub fn from_identities(root: &UserRootIdentity, dev: &DeviceIdentity, role: Role) -> Self {
        Self {
            user_pubkey_hash: root.pubkey_hash(),
            role,
            user_public: root.public_bundle(),
            devices: vec![dev.public_bundle()],
        }
    }
}

/// Admin-controlled repository history and signing-mode policy for an epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoPolicy {
    pub social_history: SocialHistoryPolicy,
    pub code_history: CodeHistoryPolicy,
    pub strict_human_presence: bool,
}

/// Signed, hash-chained repository epoch membership and key-wrapping bundle.
///
/// Every field except `signature` is covered by the admin's hybrid Ed25519 + ML-DSA-65
/// signature over canonical `postcard` bytes, binding `vcs_key_slots`, `social_key_slots`,
/// and `social_history_key_slots` into distinct authenticated positions so an untrusted
/// server cannot swap VCS and Social key slots.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpochBundle {
    pub repo_id: Uuid,
    pub epoch: u64,
    pub prev_transition_hash: Option<[u8; 32]>,
    pub policy: RepoPolicy,
    pub members: Vec<MemberEntry>,
    pub vcs_key_slots: Vec<WrappedKeySlot>,
    pub social_key_slots: Vec<WrappedKeySlot>,
    pub social_history_key_slots: Vec<WrappedKeySlot>,
    pub encrypted_vcs_history_bag: Option<EncryptedEnvelope>,
    pub encrypted_social_history_bag: Option<EncryptedEnvelope>,
    pub author_pubkey_hash: [u8; 32],
    pub signature: HybridSignature,
}

#[derive(Serialize)]
struct EpochBundleSignable<'a> {
    repo_id: Uuid,
    epoch: u64,
    prev_transition_hash: Option<[u8; 32]>,
    policy: RepoPolicy,
    members: &'a [MemberEntry],
    vcs_key_slots: &'a [WrappedKeySlot],
    social_key_slots: &'a [WrappedKeySlot],
    social_history_key_slots: &'a [WrappedKeySlot],
    encrypted_vcs_history_bag: &'a Option<EncryptedEnvelope>,
    encrypted_social_history_bag: &'a Option<EncryptedEnvelope>,
    author_pubkey_hash: [u8; 32],
}

impl EpochBundle {
    /// Compute the canonical, domain-separated BLAKE3 hash of this signed transition.
    pub fn transition_hash(&self) -> [u8; 32] {
        let encoded = postcard::to_stdvec(self).expect("EpochBundle serialization is infallible");
        let mut hasher = blake3::Hasher::new();
        hasher.update(EPOCH_TRANSITION_HASH_PREFIX);
        hasher.update(&encoded);
        *hasher.finalize().as_bytes()
    }

    /// Return the role assigned to `user_pubkey_hash` in this epoch, if present.
    pub fn member_role(&self, user_pubkey_hash: &[u8; 32]) -> Option<Role> {
        self.members
            .iter()
            .find(|m| &m.user_pubkey_hash == user_pubkey_hash)
            .map(|m| m.role)
    }

    /// Return the member's root [`HybridVerifyingKey`] for `pubkey_hash`, if present.
    ///
    /// Lookup matches `MemberEntry::user_pubkey_hash` (the hash of the user's root
    /// [`UserPublicBundle`]). Callers that also accept device signatures may inspect
    /// the matching member's `devices` field.
    pub fn find_verifying_key(&self, pubkey_hash: &[u8; 32]) -> Option<&HybridVerifyingKey> {
        self.members
            .iter()
            .find(|m| &m.user_pubkey_hash == pubkey_hash)
            .map(|m| &m.user_public.signing_vk)
    }

    fn signable_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let signable = EpochBundleSignable {
            repo_id: self.repo_id,
            epoch: self.epoch,
            prev_transition_hash: self.prev_transition_hash,
            policy: self.policy,
            members: &self.members,
            vcs_key_slots: &self.vcs_key_slots,
            social_key_slots: &self.social_key_slots,
            social_history_key_slots: &self.social_history_key_slots,
            encrypted_vcs_history_bag: &self.encrypted_vcs_history_bag,
            encrypted_social_history_bag: &self.encrypted_social_history_bag,
            author_pubkey_hash: self.author_pubkey_hash,
        };
        postcard::to_stdvec(&signable).map_err(|e| CryptoError::Serialization(e.to_string()))
    }
}

/// Create and self-sign epoch 0 for a newly initialized repository.
pub fn create_initial_epoch(
    repo_id: Uuid,
    admin_root: &UserRootIdentity,
    admin_device: &DeviceIdentity,
    policy: RepoPolicy,
) -> Result<(EpochBundle, VcsEpochKey, SocialEpochKey), CryptoError> {
    let epoch = 0;
    let admin_hash = admin_root.pubkey_hash();
    let members = vec![MemberEntry::from_identities(
        admin_root,
        admin_device,
        Role::Admin,
    )];

    let vcs_key = VcsEpochKey::generate(epoch);
    let social_key = SocialEpochKey::generate(epoch);
    let vcs_key_slots =
        wrap_secret_for_members(repo_id, epoch, &members, None, vcs_key.secret_bytes())?;
    let social_key_slots =
        wrap_secret_for_members(repo_id, epoch, &members, None, social_key.secret_bytes())?;

    let signable = EpochBundleSignable {
        repo_id,
        epoch,
        prev_transition_hash: None,
        policy,
        members: &members,
        vcs_key_slots: &vcs_key_slots,
        social_key_slots: &social_key_slots,
        social_history_key_slots: &[],
        encrypted_vcs_history_bag: &None,
        encrypted_social_history_bag: &None,
        author_pubkey_hash: admin_hash,
    };
    let signable_bytes =
        postcard::to_stdvec(&signable).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    let signature = admin_root
        .signing
        .sign(EPOCH_TRANSITION_SIG_DOMAIN, &signable_bytes);

    let bundle = EpochBundle {
        repo_id,
        epoch,
        prev_transition_hash: None,
        policy,
        members,
        vcs_key_slots,
        social_key_slots,
        social_history_key_slots: Vec::new(),
        encrypted_vcs_history_bag: None,
        encrypted_social_history_bag: None,
        author_pubkey_hash: admin_hash,
        signature,
    };

    Ok((bundle, vcs_key, social_key))
}

/// Rotate a repository to `prev.epoch + 1` with fresh `VCS_REK` and `SOCIAL_REK` keys
/// and policy-scoped encrypted history keybags.
///
/// `admin_signer` may be either the root signing key or a registered device signing key
/// of an `Admin` member in `prev.members` matching `admin_pubkey_hash`.
#[allow(clippy::too_many_arguments)]
pub fn rotate_epoch(
    prev: &EpochBundle,
    prev_vcs_history: &[VcsEpochKey],
    prev_social_history: &[SocialEpochKey],
    new_members: Vec<MemberEntry>,
    policy: RepoPolicy,
    admin_signer: &HybridSigningKeypair,
    admin_pubkey_hash: [u8; 32],
    grant_social_history_to: &[[u8; 32]],
) -> Result<(EpochBundle, VcsEpochKey, SocialEpochKey), CryptoError> {
    let next_epoch = prev
        .epoch
        .checked_add(1)
        .ok_or_else(|| CryptoError::InvalidTransition("epoch counter overflow".into()))?;

    let admin_entry = find_verified_admin(&prev.members, &admin_pubkey_hash)?;
    if !signer_matches_member(admin_entry, admin_signer.verifying_key()) {
        return Err(CryptoError::InvalidSignature);
    }

    validate_members(&new_members)?;

    let repo_id = prev.repo_id;
    let prev_transition_hash = Some(prev.transition_hash());
    let vcs_key = VcsEpochKey::generate(next_epoch);
    let social_key = SocialEpochKey::generate(next_epoch);

    let vcs_key_slots = wrap_secret_for_members(
        repo_id,
        next_epoch,
        &new_members,
        None,
        vcs_key.secret_bytes(),
    )?;
    let social_key_slots = wrap_secret_for_members(
        repo_id,
        next_epoch,
        &new_members,
        None,
        social_key.secret_bytes(),
    )?;

    let history_aad = keybag_aad(repo_id, next_epoch);

    let encrypted_vcs_history_bag = match policy.code_history {
        CodeHistoryPolicy::Full if !prev_vcs_history.is_empty() => {
            let encoded = Zeroizing::new(
                postcard::to_stdvec(prev_vcs_history)
                    .map_err(|e| CryptoError::Serialization(e.to_string()))?,
            );
            let vcs_hist_key = Zeroizing::new(derive_vcs_history_key(&vcs_key));
            Some(seal_envelope(&vcs_hist_key, history_aad, &encoded)?)
        }
        CodeHistoryPolicy::Full | CodeHistoryPolicy::FreshBaseline => None,
    };

    let (social_history_key_slots, encrypted_social_history_bag) = if prev_social_history.is_empty()
    {
        (Vec::new(), None)
    } else {
        let mut social_hist_key = Zeroizing::new([0u8; 32]);
        rand::rng().fill(&mut *social_hist_key);

        let filter: Option<HashSet<[u8; 32]>> = match policy.social_history {
            SocialHistoryPolicy::Full => None,
            SocialHistoryPolicy::FromJoin => {
                Some(grant_social_history_to.iter().copied().collect())
            }
        };

        let slots = wrap_secret_for_members(
            repo_id,
            next_epoch,
            &new_members,
            filter.as_ref(),
            &social_hist_key,
        )?;
        if slots.is_empty() {
            (Vec::new(), None)
        } else {
            let encoded = Zeroizing::new(
                postcard::to_stdvec(prev_social_history)
                    .map_err(|e| CryptoError::Serialization(e.to_string()))?,
            );
            let bag = seal_envelope(&social_hist_key, history_aad, &encoded)?;
            (slots, Some(bag))
        }
    };

    let signable = EpochBundleSignable {
        repo_id,
        epoch: next_epoch,
        prev_transition_hash,
        policy,
        members: &new_members,
        vcs_key_slots: &vcs_key_slots,
        social_key_slots: &social_key_slots,
        social_history_key_slots: &social_history_key_slots,
        encrypted_vcs_history_bag: &encrypted_vcs_history_bag,
        encrypted_social_history_bag: &encrypted_social_history_bag,
        author_pubkey_hash: admin_pubkey_hash,
    };
    let signable_bytes =
        postcard::to_stdvec(&signable).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    let signature = admin_signer.sign(EPOCH_TRANSITION_SIG_DOMAIN, &signable_bytes);

    let bundle = EpochBundle {
        repo_id,
        epoch: next_epoch,
        prev_transition_hash,
        policy,
        members: new_members,
        vcs_key_slots,
        social_key_slots,
        social_history_key_slots,
        encrypted_vcs_history_bag,
        encrypted_social_history_bag,
        author_pubkey_hash: admin_pubkey_hash,
        signature,
    };

    Ok((bundle, vcs_key, social_key))
}

/// Verify structural invariants, chain linkage, admin authorization, and the hybrid PQC
/// signature of an [`EpochBundle`].
///
/// For `epoch == 0`, `prev` and `prev_transition_hash` must be `None` and the author must be
/// an `Admin` in `bundle.members`. For `epoch > 0`, `prev` must be `Some`, `repo_id` must
/// match, `epoch == prev.epoch + 1`, `prev_transition_hash == Some(prev.transition_hash())`,
/// and the author must be an `Admin` in `prev.members`. In both cases `bundle.members` must
/// contain at least one `Admin`, no duplicate `user_pubkey_hash` entries, and consistent
/// `user_public.pubkey_hash()` bindings.
///
/// Signatures verify against either the author admin's root signing key or any of their
/// registered device signing keys in the authoritative `MemberEntry`.
pub fn verify_epoch_bundle(
    bundle: &EpochBundle,
    prev: Option<&EpochBundle>,
) -> Result<(), CryptoError> {
    let allowed_kem_hashes = validate_members(&bundle.members)?;

    let author = if bundle.epoch == 0 {
        if prev.is_some() {
            return Err(CryptoError::InvalidTransition(
                "epoch 0 must not have a previous bundle".into(),
            ));
        }
        if bundle.prev_transition_hash.is_some() {
            return Err(CryptoError::InvalidTransition(
                "epoch 0 must not set prev_transition_hash".into(),
            ));
        }
        find_verified_admin(&bundle.members, &bundle.author_pubkey_hash)?
    } else {
        let prev = prev.ok_or_else(|| {
            CryptoError::InvalidTransition("missing previous epoch bundle".into())
        })?;
        if bundle.repo_id != prev.repo_id {
            return Err(CryptoError::InvalidTransition(
                "repo_id does not match previous epoch".into(),
            ));
        }
        let expected_epoch = prev
            .epoch
            .checked_add(1)
            .ok_or_else(|| CryptoError::InvalidTransition("epoch counter overflow".into()))?;
        if bundle.epoch != expected_epoch {
            return Err(CryptoError::InvalidTransition(
                "epoch must strictly equal previous epoch + 1".into(),
            ));
        }
        if bundle.prev_transition_hash != Some(prev.transition_hash()) {
            return Err(CryptoError::InvalidTransition(
                "prev_transition_hash mismatch".into(),
            ));
        }
        find_verified_admin(&prev.members, &bundle.author_pubkey_hash)?
    };

    let expected_aad = keybag_aad(bundle.repo_id, bundle.epoch);
    validate_slots(
        &bundle.vcs_key_slots,
        &allowed_kem_hashes,
        &expected_aad,
        true,
    )?;
    validate_slots(
        &bundle.social_key_slots,
        &allowed_kem_hashes,
        &expected_aad,
        true,
    )?;
    let require_full_social_history = bundle.policy.social_history == SocialHistoryPolicy::Full
        && bundle.encrypted_social_history_bag.is_some();
    validate_slots(
        &bundle.social_history_key_slots,
        &allowed_kem_hashes,
        &expected_aad,
        require_full_social_history,
    )?;

    if bundle.policy.code_history == CodeHistoryPolicy::FreshBaseline
        && bundle.encrypted_vcs_history_bag.is_some()
    {
        return Err(CryptoError::InvalidTransition(
            "FreshBaseline policy must not carry encrypted_vcs_history_bag".into(),
        ));
    }
    if let Some(env) = &bundle.encrypted_vcs_history_bag {
        if env.aad != expected_aad {
            return Err(CryptoError::InvalidTransition(
                "encrypted_vcs_history_bag AAD mismatch".into(),
            ));
        }
    }
    match &bundle.encrypted_social_history_bag {
        Some(env) => {
            if env.aad != expected_aad {
                return Err(CryptoError::InvalidTransition(
                    "encrypted_social_history_bag AAD mismatch".into(),
                ));
            }
            if bundle.social_history_key_slots.is_empty() {
                return Err(CryptoError::InvalidTransition(
                    "encrypted_social_history_bag present without social_history_key_slots".into(),
                ));
            }
        }
        None => {
            if !bundle.social_history_key_slots.is_empty() {
                return Err(CryptoError::InvalidTransition(
                    "social_history_key_slots present without encrypted_social_history_bag".into(),
                ));
            }
        }
    }

    let signable_bytes = bundle.signable_bytes()?;
    verify_member_signature(author, &signable_bytes, &bundle.signature)
}

/// Unwrap the current epoch's `VCS_REK` and `SOCIAL_REK` keys plus any historical epoch keys
/// authorized for `recipient_kem` inside `bundle`.
pub fn unwrap_epoch_keys_for_member(
    bundle: &EpochBundle,
    recipient_kem: &HybridKemKeypair,
) -> Result<
    (
        VcsEpochKey,
        SocialEpochKey,
        Vec<VcsEpochKey>,
        Vec<SocialEpochKey>,
    ),
    CryptoError,
> {
    let recipient_hash = recipient_kem.public_key().key_hash();

    let vcs_slot = bundle
        .vcs_key_slots
        .iter()
        .find(|s| s.recipient_key_hash == recipient_hash)
        .ok_or(CryptoError::AuthenticationFailed)?;
    let vcs_secret = Zeroizing::new(unwrap_secret(
        bundle.repo_id,
        bundle.epoch,
        recipient_kem,
        vcs_slot,
    )?);
    let vcs_key = VcsEpochKey::from_secret(bundle.epoch, *vcs_secret);

    let social_slot = bundle
        .social_key_slots
        .iter()
        .find(|s| s.recipient_key_hash == recipient_hash)
        .ok_or(CryptoError::AuthenticationFailed)?;
    let social_secret = Zeroizing::new(unwrap_secret(
        bundle.repo_id,
        bundle.epoch,
        recipient_kem,
        social_slot,
    )?);
    let social_key = SocialEpochKey::from_secret(bundle.epoch, *social_secret);

    let history_aad = keybag_aad(bundle.repo_id, bundle.epoch);

    let vcs_history = match &bundle.encrypted_vcs_history_bag {
        Some(env) => {
            let vcs_hist_key = Zeroizing::new(derive_vcs_history_key(&vcs_key));
            let plaintext = Zeroizing::new(open_envelope(&vcs_hist_key, &history_aad, env)?);
            postcard::from_bytes(&plaintext)
                .map_err(|e| CryptoError::Serialization(e.to_string()))?
        }
        None => Vec::new(),
    };

    let social_history = match &bundle.encrypted_social_history_bag {
        Some(env) => match bundle
            .social_history_key_slots
            .iter()
            .find(|s| s.recipient_key_hash == recipient_hash)
        {
            Some(slot) => {
                let social_hist_key = Zeroizing::new(unwrap_secret(
                    bundle.repo_id,
                    bundle.epoch,
                    recipient_kem,
                    slot,
                )?);
                let plaintext = Zeroizing::new(open_envelope(&social_hist_key, &history_aad, env)?);
                postcard::from_bytes(&plaintext)
                    .map_err(|e| CryptoError::Serialization(e.to_string()))?
            }
            None => Vec::new(),
        },
        None => Vec::new(),
    };

    Ok((vcs_key, social_key, vcs_history, social_history))
}

fn keybag_aad(repo_id: Uuid, epoch: u64) -> AadContext {
    AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id,
        epoch,
        object_type: ObjectType::KeyBag,
    }
}

fn derive_vcs_history_key(vcs_key: &VcsEpochKey) -> [u8; 32] {
    *blake3::keyed_hash(vcs_key.secret_bytes(), VCS_HISTORY_ENC_LABEL).as_bytes()
}

fn validate_members(members: &[MemberEntry]) -> Result<HashSet<[u8; 32]>, CryptoError> {
    if members.is_empty() {
        return Err(CryptoError::InvalidTransition(
            "member list must not be empty".into(),
        ));
    }

    let mut seen_users = HashSet::with_capacity(members.len());
    let mut allowed_kem_hashes = HashSet::new();
    let mut has_admin = false;

    for member in members {
        if member.user_public.pubkey_hash() != member.user_pubkey_hash {
            return Err(CryptoError::InvalidTransition(
                "member user_pubkey_hash does not match user_public".into(),
            ));
        }
        if !seen_users.insert(member.user_pubkey_hash) {
            return Err(CryptoError::InvalidTransition(
                "duplicate user_pubkey_hash in member list".into(),
            ));
        }
        if member.role == Role::Admin {
            has_admin = true;
        }
        allowed_kem_hashes.insert(member.user_public.recovery_kem_pk.key_hash());
        for dev in &member.devices {
            allowed_kem_hashes.insert(dev.kem_pk.key_hash());
        }
    }

    if !has_admin {
        return Err(CryptoError::InvalidTransition(
            "member list must retain at least one Admin".into(),
        ));
    }

    Ok(allowed_kem_hashes)
}

fn find_verified_admin<'a>(
    members: &'a [MemberEntry],
    author_pubkey_hash: &[u8; 32],
) -> Result<&'a MemberEntry, CryptoError> {
    let entry = members
        .iter()
        .find(|m| &m.user_pubkey_hash == author_pubkey_hash)
        .ok_or_else(|| CryptoError::InvalidTransition("author is not a member".into()))?;
    if entry.role != Role::Admin {
        return Err(CryptoError::InvalidTransition(
            "author must have Admin role".into(),
        ));
    }
    if entry.user_public.pubkey_hash() != entry.user_pubkey_hash {
        return Err(CryptoError::InvalidTransition(
            "author user_pubkey_hash does not match user_public".into(),
        ));
    }
    Ok(entry)
}

fn signer_matches_member(member: &MemberEntry, signer_vk: &HybridVerifyingKey) -> bool {
    member.user_public.signing_vk == *signer_vk
        || member.devices.iter().any(|d| d.signing_vk == *signer_vk)
}

fn verify_member_signature(
    author: &MemberEntry,
    payload: &[u8],
    sig: &HybridSignature,
) -> Result<(), CryptoError> {
    if author
        .user_public
        .signing_vk
        .verify(EPOCH_TRANSITION_SIG_DOMAIN, payload, sig)
        .is_ok()
    {
        return Ok(());
    }
    for dev in &author.devices {
        if dev
            .signing_vk
            .verify(EPOCH_TRANSITION_SIG_DOMAIN, payload, sig)
            .is_ok()
        {
            return Ok(());
        }
    }
    Err(CryptoError::InvalidSignature)
}

fn validate_slots(
    slots: &[WrappedKeySlot],
    allowed_kem_hashes: &HashSet<[u8; 32]>,
    expected_aad: &AadContext,
    require_full_coverage: bool,
) -> Result<(), CryptoError> {
    let mut seen = HashSet::with_capacity(slots.len());
    for slot in slots {
        if slot.wrapped_key.aad != *expected_aad {
            return Err(CryptoError::InvalidTransition(
                "wrapped key slot AAD mismatch".into(),
            ));
        }
        if !allowed_kem_hashes.contains(&slot.recipient_key_hash) {
            return Err(CryptoError::InvalidTransition(
                "wrapped key slot targets non-member KEM key".into(),
            ));
        }
        if !seen.insert(slot.recipient_key_hash) {
            return Err(CryptoError::InvalidTransition(
                "duplicate recipient_key_hash in wrapped key slots".into(),
            ));
        }
    }
    if require_full_coverage && seen.len() != allowed_kem_hashes.len() {
        return Err(CryptoError::InvalidTransition(
            "wrapped key slots missing one or more member KEM keys".into(),
        ));
    }
    Ok(())
}

fn wrap_secret_for_members(
    repo_id: Uuid,
    epoch: u64,
    members: &[MemberEntry],
    filter_users: Option<&HashSet<[u8; 32]>>,
    secret: &[u8; 32],
) -> Result<Vec<WrappedKeySlot>, CryptoError> {
    let mut seen_kem_hashes = HashSet::new();
    let mut slots = Vec::new();

    for member in members {
        if let Some(allowed) = filter_users {
            if !allowed.contains(&member.user_pubkey_hash) {
                continue;
            }
        }

        let recovery_hash = member.user_public.recovery_kem_pk.key_hash();
        if seen_kem_hashes.insert(recovery_hash) {
            slots.push(wrap_secret_for_recipient(
                repo_id,
                epoch,
                &member.user_public.recovery_kem_pk,
                secret,
            )?);
        }

        for dev in &member.devices {
            let dev_hash = dev.kem_pk.key_hash();
            if seen_kem_hashes.insert(dev_hash) {
                slots.push(wrap_secret_for_recipient(
                    repo_id,
                    epoch,
                    &dev.kem_pk,
                    secret,
                )?);
            }
        }
    }

    Ok(slots)
}
