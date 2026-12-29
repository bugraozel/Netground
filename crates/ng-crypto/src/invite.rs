//! Signed, expirable, audience-bound invite grants and explicit revocations.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::envelope::ObjectType;
use crate::hybrid_sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
use crate::membership::{EpochBundle, MemberEntry, Role};
use crate::CryptoError;

/// Hybrid signature domain separator for [`SignedInviteGrant`].
pub const INVITE_GRANT_SIG_DOMAIN: &str = "netground-v1-invite-grant";
/// Hybrid signature domain separator for [`InviteRevocation`].
pub const INVITE_REVOCATION_SIG_DOMAIN: &str = "netground-v1-invite-revocation";
/// Maximum allowed invite lifetime in seconds (30 days).
pub const MAX_INVITE_TTL_SECS: i64 = 30 * 24 * 60 * 60;
/// Maximum allowed reuse count per invite grant.
pub const MAX_INVITE_USES: u32 = 100;
/// Maximum character length of an optional invite note.
pub const MAX_INVITE_NOTE_CHARS: usize = 160;

const INVITE_GRANT_HASH_DOMAIN: &[u8] = b"netground-v1-invite-grant-hash\0";

/// Structured reason recorded on a signed [`InviteRevocation`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteRevocationReason {
    Manual,
    Leaked,
    Superseded,
    MemberRemoved,
}

/// Admin-signed, expirable, optionally audience-bound invitation authorization.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedInviteGrant {
    pub invite_id: Uuid,
    pub repo_id: Uuid,
    pub epoch_issued: u64,
    pub role: Role,
    pub audience_pubkey_hash: Option<[u8; 32]>,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub max_uses: u32,
    pub note: String,
    pub issuer_pubkey_hash: [u8; 32],
    pub signature: HybridSignature,
}

/// Admin-signed revocation preventing future admission via `invite_id`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteRevocation {
    pub repo_id: Uuid,
    pub invite_id: Uuid,
    pub epoch: u64,
    pub revoked_at_unix: i64,
    pub reason: InviteRevocationReason,
    pub issuer_pubkey_hash: [u8; 32],
    pub signature: HybridSignature,
}

#[derive(Serialize)]
struct InviteGrantSignable<'a> {
    object_type: ObjectType,
    invite_id: Uuid,
    repo_id: Uuid,
    epoch_issued: u64,
    role: Role,
    audience_pubkey_hash: Option<[u8; 32]>,
    created_at_unix: i64,
    expires_at_unix: i64,
    max_uses: u32,
    note: &'a str,
    issuer_pubkey_hash: [u8; 32],
}

#[derive(Serialize)]
struct InviteRevocationSignable {
    object_type: ObjectType,
    repo_id: Uuid,
    invite_id: Uuid,
    epoch: u64,
    revoked_at_unix: i64,
    reason: InviteRevocationReason,
    issuer_pubkey_hash: [u8; 32],
}

fn validate_note(note: &str) -> Result<(), CryptoError> {
    if note.chars().count() > MAX_INVITE_NOTE_CHARS {
        return Err(CryptoError::InvalidTransition(
            "invite note too long".into(),
        ));
    }
    if note
        .chars()
        .any(|c| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'))
    {
        return Err(CryptoError::InvalidTransition(
            "invite note contains forbidden characters".into(),
        ));
    }
    Ok(())
}

fn validate_grant_fields(
    created_at_unix: i64,
    expires_at_unix: i64,
    max_uses: u32,
    note: &str,
) -> Result<(), CryptoError> {
    let ttl = expires_at_unix
        .checked_sub(created_at_unix)
        .ok_or_else(|| CryptoError::InvalidTransition("invalid invite expiry range".into()))?;
    if ttl <= 0 || ttl > MAX_INVITE_TTL_SECS {
        return Err(CryptoError::InvalidTransition(
            "invite expiry must be between 1 second and 30 days".into(),
        ));
    }
    if !(1..=MAX_INVITE_USES).contains(&max_uses) {
        return Err(CryptoError::InvalidTransition(
            "invite max_uses must be between 1 and 100".into(),
        ));
    }
    validate_note(note)
}

fn find_verified_admin<'a>(
    epoch: &'a EpochBundle,
    issuer_pubkey_hash: &[u8; 32],
) -> Result<&'a MemberEntry, CryptoError> {
    let entry = epoch
        .members
        .iter()
        .find(|m| &m.user_pubkey_hash == issuer_pubkey_hash)
        .ok_or_else(|| CryptoError::InvalidTransition("issuer is not a member".into()))?;
    if entry.role != Role::Admin {
        return Err(CryptoError::InvalidTransition(
            "issuer must have Admin role".into(),
        ));
    }
    if entry.user_public.pubkey_hash() != entry.user_pubkey_hash {
        return Err(CryptoError::InvalidTransition(
            "issuer user_pubkey_hash mismatch".into(),
        ));
    }
    Ok(entry)
}

fn signer_matches_admin(admin: &MemberEntry, vk: &HybridVerifyingKey) -> bool {
    admin.user_public.signing_vk == *vk || admin.devices.iter().any(|d| d.signing_vk == *vk)
}

fn verify_admin_signature(
    admin: &MemberEntry,
    domain: &str,
    payload: &[u8],
    signature: &HybridSignature,
) -> Result<(), CryptoError> {
    if admin
        .user_public
        .signing_vk
        .verify(domain, payload, signature)
        .is_ok()
    {
        return Ok(());
    }
    for device in &admin.devices {
        if device.signing_vk.verify(domain, payload, signature).is_ok() {
            return Ok(());
        }
    }
    Err(CryptoError::InvalidSignature)
}

impl SignedInviteGrant {
    /// Canonical BLAKE3 hash binding every grant field and signature.
    pub fn grant_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(INVITE_GRANT_HASH_DOMAIN);
        let bytes = postcard::to_stdvec(self).expect("serializable invite grant");
        hasher.update(&(bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);
        *hasher.finalize().as_bytes()
    }

    fn signable_bytes(&self) -> Result<Vec<u8>, CryptoError> {
        let signable = InviteGrantSignable {
            object_type: ObjectType::InviteGrant,
            invite_id: self.invite_id,
            repo_id: self.repo_id,
            epoch_issued: self.epoch_issued,
            role: self.role,
            audience_pubkey_hash: self.audience_pubkey_hash,
            created_at_unix: self.created_at_unix,
            expires_at_unix: self.expires_at_unix,
            max_uses: self.max_uses,
            note: &self.note,
            issuer_pubkey_hash: self.issuer_pubkey_hash,
        };
        postcard::to_stdvec(&signable).map_err(|e| CryptoError::Serialization(e.to_string()))
    }
}

/// Sign a new [`SignedInviteGrant`] as an active `Role::Admin` in `epoch_at_issue`.
#[allow(clippy::too_many_arguments)]
pub fn create_invite_grant(
    epoch_at_issue: &EpochBundle,
    role: Role,
    audience_pubkey_hash: Option<[u8; 32]>,
    created_at_unix: i64,
    expires_at_unix: i64,
    max_uses: u32,
    note: String,
    admin_signer: &HybridSigningKeypair,
    admin_pubkey_hash: [u8; 32],
) -> Result<SignedInviteGrant, CryptoError> {
    let trimmed_note = note.trim().to_owned();
    validate_grant_fields(created_at_unix, expires_at_unix, max_uses, &trimmed_note)?;
    let admin = find_verified_admin(epoch_at_issue, &admin_pubkey_hash)?;
    if !signer_matches_admin(admin, admin_signer.verifying_key()) {
        return Err(CryptoError::InvalidSignature);
    }

    let invite_id = Uuid::new_v4();
    let signable = InviteGrantSignable {
        object_type: ObjectType::InviteGrant,
        invite_id,
        repo_id: epoch_at_issue.repo_id,
        epoch_issued: epoch_at_issue.epoch,
        role,
        audience_pubkey_hash,
        created_at_unix,
        expires_at_unix,
        max_uses,
        note: &trimmed_note,
        issuer_pubkey_hash: admin_pubkey_hash,
    };
    let bytes =
        postcard::to_stdvec(&signable).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    let signature = admin_signer.sign(INVITE_GRANT_SIG_DOMAIN, &bytes);

    Ok(SignedInviteGrant {
        invite_id,
        repo_id: epoch_at_issue.repo_id,
        epoch_issued: epoch_at_issue.epoch,
        role,
        audience_pubkey_hash,
        created_at_unix,
        expires_at_unix,
        max_uses,
        note: trimmed_note,
        issuer_pubkey_hash: admin_pubkey_hash,
        signature,
    })
}

/// Cryptographically verify a [`SignedInviteGrant`] against the epoch in which it was issued.
pub fn verify_invite_grant(
    grant: &SignedInviteGrant,
    epoch_at_issue: &EpochBundle,
) -> Result<(), CryptoError> {
    if grant.repo_id != epoch_at_issue.repo_id || grant.epoch_issued != epoch_at_issue.epoch {
        return Err(CryptoError::InvalidTransition(
            "invite grant repo/epoch mismatch".into(),
        ));
    }
    if grant.invite_id.is_nil() {
        return Err(CryptoError::InvalidTransition("nil invite_id".into()));
    }
    if grant.note.trim() != grant.note {
        return Err(CryptoError::InvalidTransition(
            "invite note must be trimmed".into(),
        ));
    }
    validate_grant_fields(
        grant.created_at_unix,
        grant.expires_at_unix,
        grant.max_uses,
        &grant.note,
    )?;
    let admin = find_verified_admin(epoch_at_issue, &grant.issuer_pubkey_hash)?;
    let bytes = grant.signable_bytes()?;
    verify_admin_signature(admin, INVITE_GRANT_SIG_DOMAIN, &bytes, &grant.signature)
}

/// Enforce expiry, revocation, usage cap, and optional audience binding before admission.
pub fn check_invite_grant_usable(
    grant: &SignedInviteGrant,
    candidate_pubkey_hash: [u8; 32],
    now_unix: i64,
    used_count: u32,
    revoked: bool,
) -> Result<(), CryptoError> {
    if revoked {
        return Err(CryptoError::InvalidTransition(
            "invite grant has been revoked".into(),
        ));
    }
    if now_unix >= grant.expires_at_unix {
        return Err(CryptoError::InvalidTransition(
            "invite grant has expired".into(),
        ));
    }
    if used_count >= grant.max_uses {
        return Err(CryptoError::InvalidTransition(
            "invite grant usage limit reached".into(),
        ));
    }
    if let Some(audience) = grant.audience_pubkey_hash {
        if audience != candidate_pubkey_hash {
            return Err(CryptoError::InvalidTransition(
                "invite grant is bound to a different identity".into(),
            ));
        }
    }
    Ok(())
}

/// Sign an [`InviteRevocation`] as an active `Role::Admin` in `epoch`.
pub fn create_invite_revocation(
    epoch: &EpochBundle,
    invite_id: Uuid,
    revoked_at_unix: i64,
    reason: InviteRevocationReason,
    admin_signer: &HybridSigningKeypair,
    admin_pubkey_hash: [u8; 32],
) -> Result<InviteRevocation, CryptoError> {
    if invite_id.is_nil() {
        return Err(CryptoError::InvalidTransition("nil invite_id".into()));
    }
    let admin = find_verified_admin(epoch, &admin_pubkey_hash)?;
    if !signer_matches_admin(admin, admin_signer.verifying_key()) {
        return Err(CryptoError::InvalidSignature);
    }
    let signable = InviteRevocationSignable {
        object_type: ObjectType::InviteRevocation,
        repo_id: epoch.repo_id,
        invite_id,
        epoch: epoch.epoch,
        revoked_at_unix,
        reason,
        issuer_pubkey_hash: admin_pubkey_hash,
    };
    let bytes =
        postcard::to_stdvec(&signable).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    let signature = admin_signer.sign(INVITE_REVOCATION_SIG_DOMAIN, &bytes);

    Ok(InviteRevocation {
        repo_id: epoch.repo_id,
        invite_id,
        epoch: epoch.epoch,
        revoked_at_unix,
        reason,
        issuer_pubkey_hash: admin_pubkey_hash,
        signature,
    })
}

/// Cryptographically verify an [`InviteRevocation`] against the signing epoch.
pub fn verify_invite_revocation(
    revocation: &InviteRevocation,
    epoch: &EpochBundle,
) -> Result<(), CryptoError> {
    if revocation.repo_id != epoch.repo_id || revocation.epoch != epoch.epoch {
        return Err(CryptoError::InvalidTransition(
            "invite revocation repo/epoch mismatch".into(),
        ));
    }
    if revocation.invite_id.is_nil() {
        return Err(CryptoError::InvalidTransition("nil invite_id".into()));
    }
    let admin = find_verified_admin(epoch, &revocation.issuer_pubkey_hash)?;
    let signable = InviteRevocationSignable {
        object_type: ObjectType::InviteRevocation,
        repo_id: revocation.repo_id,
        invite_id: revocation.invite_id,
        epoch: revocation.epoch,
        revoked_at_unix: revocation.revoked_at_unix,
        reason: revocation.reason,
        issuer_pubkey_hash: revocation.issuer_pubkey_hash,
    };
    let bytes =
        postcard::to_stdvec(&signable).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    verify_admin_signature(
        admin,
        INVITE_REVOCATION_SIG_DOMAIN,
        &bytes,
        &revocation.signature,
    )
}
