//! Encrypted, hash-chained, hybrid-PQC-signed team social feed events.

use std::collections::HashMap;

use ng_crypto::{
    open_envelope, seal_envelope, AadContext, CryptoError, EncryptedEnvelope, HybridSignature,
    HybridSigningKeypair, HybridVerifyingKey, ObjectType, SocialEpochKey, PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::SocialError;

/// Hybrid signature domain separator for team social events.
pub const SOCIAL_EVENT_SIG_DOMAIN: &str = "netground-v1-social-event";

const SOCIAL_EVENT_HASH_DOMAIN: &[u8] = b"netground-v1-social-event-hash\0";

/// Review verdict attached to a [`SocialEventKind::ReviewComment`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReviewStatus {
    CommentOnly,
    Lgtm,
    ChangesRequested,
}

/// Encrypted social feed event variants (`"knk güncelledim"` pings, chat notes, inline reviews).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SocialEventKind {
    CommitPing {
        message: String,
        commit_oid: String,
        changed_files_count: u32,
        mentions: Vec<String>,
    },
    ChatNote {
        message: String,
        mentions: Vec<String>,
    },
    ReviewComment {
        commit_oid: String,
        file_path: String,
        start_line: u32,
        end_line: u32,
        body: String,
        status: ReviewStatus,
    },
    ChatVisibility {
        target: [u8; 32],
        generation: u64,
        hidden: bool,
    },
    TaskLabels {
        revision: u64,
        change: TaskLabelChange,
    },
    ChatChannels {
        revision: u64,
        channels: Vec<ChatChannelChange>,
    },
    InviteLifecycle {
        change: InviteLedgerChange,
    },
    PrivateChannelEpoch {
        bundle: Box<ng_crypto::ChannelEpochBundle>,
    },
    PrivateChannelMessage {
        channel_id: String,
        channel_epoch: u64,
        sealed: EncryptedEnvelope,
    },
    PrivateChannelCarry {
        bundles: Vec<ng_crypto::ChannelEpochBundle>,
    },
    AttachmentMessage {
        channel_id: String,
        caption: String,
        attachments: Vec<ng_crypto::AttachmentMeta>,
    },
    PrivateChannelAttachment {
        channel_id: String,
        channel_epoch: u64,
        sealed: EncryptedEnvelope,
    },
    ProfileAvatar {
        avatar: Option<ng_crypto::ProfileAvatarMeta>,
    },
}

/// Plaintext payload sealed inside a [`SocialEventKind::PrivateChannelAttachment`] under a
/// private channel's `ChannelEpochKey`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateChannelAttachmentPayload {
    pub channel_id: String,
    pub channel_epoch: u64,
    pub author_display_hint: String,
    pub created_at_unix: i64,
    pub caption: String,
    pub attachments: Vec<ng_crypto::AttachmentMeta>,
}

/// Plaintext payload sealed inside a [`SocialEventKind::PrivateChannelMessage`] under a
/// private channel's `ChannelEpochKey`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateChannelMessagePayload {
    pub channel_id: String,
    pub channel_epoch: u64,
    pub author_display_hint: String,
    pub created_at_unix: i64,
    pub message: String,
}

impl SocialEventKind {
    pub fn object_type(&self) -> ObjectType {
        match self {
            Self::ChatVisibility { .. } => ObjectType::ChatModeration,
            Self::TaskLabels { .. } => ObjectType::ProjectTaskLabels,
            Self::ChatChannels { .. } => ObjectType::ProjectChatChannels,
            Self::InviteLifecycle {
                change: InviteLedgerChange::Revoke { .. },
            } => ObjectType::InviteRevocation,
            Self::InviteLifecycle { .. } => ObjectType::InviteGrant,
            Self::PrivateChannelEpoch { .. } | Self::PrivateChannelCarry { .. } => {
                ObjectType::ChannelEpochBundle
            }
            Self::PrivateChannelMessage { .. } | Self::PrivateChannelAttachment { .. } => {
                ObjectType::ChannelMessage
            }
            Self::ProfileAvatar { .. } => ObjectType::ProfileAvatar,
            _ => ObjectType::SocialEvent,
        }
    }
}

pub fn role_allows_event(role: ng_crypto::Role, object_type: ObjectType) -> bool {
    match object_type {
        ObjectType::SocialEvent | ObjectType::ChannelMessage | ObjectType::ProfileAvatar => {
            role.can_write()
        }
        ObjectType::ChatModeration | ObjectType::ProjectChatChannels => role.can_moderate(),
        ObjectType::ProjectTaskLabels
        | ObjectType::InviteGrant
        | ObjectType::InviteRevocation
        | ObjectType::ChannelEpochBundle => role == ng_crypto::Role::Admin,
        _ => false,
    }
}

/// Baseline invite record carried forward when admitting members under `FromJoin`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteCarryRecord {
    pub grant: ng_crypto::SignedInviteGrant,
    pub admitted_members: Vec<[u8; 32]>,
    pub revocation: Option<ng_crypto::InviteRevocation>,
}

/// Admin-signed invite lifecycle event sealed inside the encrypted project feed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InviteLedgerChange {
    Issue {
        grant: ng_crypto::SignedInviteGrant,
    },
    Revoke {
        revocation: ng_crypto::InviteRevocation,
    },
    Consume {
        invite_id: Uuid,
        admitted_pubkey_hash: [u8; 32],
        admitted_epoch: u64,
        consumed_at_unix: i64,
    },
    Carry {
        records: Vec<InviteCarryRecord>,
    },
}

/// A channel update uses the original message routing key, even after a rename.
/// At positive revisions only (name = None, archived = false) reopens an
/// archive. Named updates cannot reopen it. Revision zero is an invite snapshot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatChannelChange {
    pub id: String,
    pub name: Option<String>,
    pub archived: bool,
}

/// Work assignments are project metadata and carry no membership permissions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TaskLabel {
    pub id: Uuid,
    pub name: String,
    pub members: std::collections::BTreeSet<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TaskLabelChange {
    Create {
        id: Uuid,
        name: String,
    },
    Rename {
        id: Uuid,
        name: String,
    },
    Delete {
        id: Uuid,
    },
    Assign {
        id: Uuid,
        member: [u8; 32],
        assigned: bool,
    },
    Carry {
        labels: Vec<TaskLabel>,
    },
}

/// Plaintext social event payload sealed inside a [`SignedSocialEvent`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SocialEventPayload {
    pub author_display_hint: String,
    pub created_at_unix: i64,
    pub kind: SocialEventKind,
}

/// Hash-chained, hybrid-PQC-signed social event containing an AEAD-encrypted [`SocialEventPayload`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedSocialEvent {
    pub repo_id: Uuid,
    pub epoch: u64,
    pub seq: u64,
    pub prev_event_hash: Option<[u8; 32]>,
    pub encrypted_payload: EncryptedEnvelope,
    pub author_pubkey_hash: [u8; 32],
    pub signature: HybridSignature,
}

impl SignedSocialEvent {
    pub fn has_valid_aad(&self) -> bool {
        let aad = self.encrypted_payload.aad;
        matches!(
            aad.object_type,
            ObjectType::SocialEvent
                | ObjectType::ChatModeration
                | ObjectType::ProjectTaskLabels
                | ObjectType::ProjectChatChannels
                | ObjectType::InviteGrant
                | ObjectType::InviteRevocation
                | ObjectType::ChannelEpochBundle
                | ObjectType::ChannelMessage
                | ObjectType::ProfileAvatar
        ) && aad.protocol_version == PROTOCOL_VERSION
            && aad.repo_id == self.repo_id
            && aad.epoch == self.epoch
    }

    /// Compute the canonical BLAKE3 event hash committing to all canonical fields and signature.
    pub fn event_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(SOCIAL_EVENT_HASH_DOMAIN);
        let signing_bytes = canonical_signing_bytes(
            self.repo_id,
            self.epoch,
            self.seq,
            self.prev_event_hash,
            &self.author_pubkey_hash,
            &self.encrypted_payload,
        );
        hasher.update(&signing_bytes);
        let ed_len = u32::try_from(self.signature.ed25519_sig.len()).unwrap_or(u32::MAX);
        hasher.update(&ed_len.to_be_bytes());
        hasher.update(&self.signature.ed25519_sig);
        let mldsa_len = u32::try_from(self.signature.mldsa_sig.len()).unwrap_or(u32::MAX);
        hasher.update(&mldsa_len.to_be_bytes());
        hasher.update(&self.signature.mldsa_sig);
        *hasher.finalize().as_bytes()
    }
}

/// Encrypt `payload` under `key.social_enc_key()` and sign the event envelope with `signer`.
pub fn create_signed_event(
    repo_id: Uuid,
    key: &SocialEpochKey,
    seq: u64,
    prev_hash: Option<[u8; 32]>,
    payload: &SocialEventPayload,
    signer: &HybridSigningKeypair,
    author_pubkey_hash: [u8; 32],
) -> Result<SignedSocialEvent, SocialError> {
    let plaintext = Zeroizing::new(
        postcard::to_stdvec(payload).map_err(|e| SocialError::Serialization(e.to_string()))?,
    );
    let aad = AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id,
        epoch: key.epoch,
        object_type: payload.kind.object_type(),
    };
    let enc_key = Zeroizing::new(key.social_enc_key());
    let encrypted_payload = seal_envelope(&enc_key, aad, &plaintext)?;

    let msg = canonical_signing_bytes(
        repo_id,
        key.epoch,
        seq,
        prev_hash,
        &author_pubkey_hash,
        &encrypted_payload,
    );
    let signature = signer.sign(SOCIAL_EVENT_SIG_DOMAIN, &msg);

    Ok(SignedSocialEvent {
        repo_id,
        epoch: key.epoch,
        seq,
        prev_event_hash: prev_hash,
        encrypted_payload,
        author_pubkey_hash,
        signature,
    })
}

/// Verify the hybrid Ed25519 + ML-DSA-65 signature over `event`'s canonical signing bytes.
pub fn verify_event_signature(
    event: &SignedSocialEvent,
    verifier: &HybridVerifyingKey,
) -> Result<(), SocialError> {
    let msg = canonical_signing_bytes(
        event.repo_id,
        event.epoch,
        event.seq,
        event.prev_event_hash,
        &event.author_pubkey_hash,
        &event.encrypted_payload,
    );
    verifier.verify(SOCIAL_EVENT_SIG_DOMAIN, &msg, &event.signature)?;
    Ok(())
}

/// Verify causal chain linkage, AAD binding, and hybrid signature on `event`, then decrypt if
/// `keys` contains the event's epoch key.
///
/// Returns `Ok(None)` when `keys` does not hold `event.epoch` (e.g., pre-join epochs for a
/// `FromJoin` member) after verifying `prev_event_hash`, AAD binding, and the hybrid signature.
pub fn verify_and_decrypt_event(
    event: &SignedSocialEvent,
    keys: &HashMap<u64, SocialEpochKey>,
    verifier: &HybridVerifyingKey,
    expected_prev_hash: Option<[u8; 32]>,
) -> Result<Option<SocialEventPayload>, SocialError> {
    if event.prev_event_hash != expected_prev_hash {
        return Err(SocialError::BrokenChain);
    }

    let expected_aad = event.encrypted_payload.aad;
    if !event.has_valid_aad() {
        return Err(SocialError::Crypto(CryptoError::AuthenticationFailed));
    }

    verify_event_signature(event, verifier)?;

    let Some(key) = keys.get(&event.epoch) else {
        return Ok(None);
    };
    if key.epoch != event.epoch {
        return Err(SocialError::EventEpochMismatch {
            expected: event.epoch,
            actual: key.epoch,
        });
    }

    let enc_key = Zeroizing::new(key.social_enc_key());
    let plaintext = Zeroizing::new(open_envelope(
        &enc_key,
        &expected_aad,
        &event.encrypted_payload,
    )?);
    let payload = postcard::from_bytes::<SocialEventPayload>(&plaintext)
        .map_err(|e| SocialError::Serialization(e.to_string()))?;
    if payload.kind.object_type() != expected_aad.object_type {
        return Err(SocialError::Crypto(CryptoError::AuthenticationFailed));
    }
    Ok(Some(payload))
}

fn canonical_signing_bytes(
    repo_id: Uuid,
    epoch: u64,
    seq: u64,
    prev_event_hash: Option<[u8; 32]>,
    author_pubkey_hash: &[u8; 32],
    encrypted_payload: &EncryptedEnvelope,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        2 + 16 + 8 + 8 + 33 + 32 + 27 + 24 + 32 + 8 + encrypted_payload.ciphertext.len(),
    );
    out.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    out.extend_from_slice(repo_id.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    match prev_event_hash {
        None => out.push(0),
        Some(prev) => {
            out.push(1);
            out.extend_from_slice(&prev);
        }
    }
    out.extend_from_slice(author_pubkey_hash);
    out.extend_from_slice(&encrypted_payload.aad.to_bytes());
    out.extend_from_slice(&encrypted_payload.nonce);
    out.extend_from_slice(&encrypted_payload.key_commitment);
    out.extend_from_slice(&(encrypted_payload.ciphertext.len() as u64).to_be_bytes());
    out.extend_from_slice(&encrypted_payload.ciphertext);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resigned_cross_repo_and_cross_epoch_aad_forgery_is_rejected() {
        let repo_a = Uuid::new_v4();
        let repo_b = Uuid::new_v4();
        let key0 = SocialEpochKey::generate(0);
        let key1 = SocialEpochKey::generate(1);
        let signer = HybridSigningKeypair::generate();
        let author_hash = [0x44; 32];
        let payload = SocialEventPayload {
            author_display_hint: "alice".into(),
            created_at_unix: 1_766_580_200,
            kind: SocialEventKind::ChatNote {
                message: "hello".into(),
                mentions: vec![],
            },
        };

        let original =
            create_signed_event(repo_a, &key0, 1, None, &payload, &signer, author_hash).unwrap();

        // Cross-repo replay with forged AAD metadata and fresh valid signature
        let mut cross_repo_env = original.encrypted_payload.clone();
        cross_repo_env.aad.repo_id = repo_b;
        let msg_b = canonical_signing_bytes(
            repo_b,
            original.epoch,
            original.seq,
            original.prev_event_hash,
            &author_hash,
            &cross_repo_env,
        );
        let forged_repo = SignedSocialEvent {
            repo_id: repo_b,
            epoch: original.epoch,
            seq: original.seq,
            prev_event_hash: original.prev_event_hash,
            encrypted_payload: cross_repo_env,
            author_pubkey_hash: author_hash,
            signature: signer.sign(SOCIAL_EVENT_SIG_DOMAIN, &msg_b),
        };

        // Cross-epoch replay with forged AAD metadata and fresh valid signature
        let mut cross_epoch_env = original.encrypted_payload.clone();
        cross_epoch_env.aad.epoch = 1;
        let msg_e1 = canonical_signing_bytes(
            repo_a,
            1,
            original.seq,
            original.prev_event_hash,
            &author_hash,
            &cross_epoch_env,
        );
        let forged_epoch = SignedSocialEvent {
            repo_id: repo_a,
            epoch: 1,
            seq: original.seq,
            prev_event_hash: original.prev_event_hash,
            encrypted_payload: cross_epoch_env,
            author_pubkey_hash: author_hash,
            signature: signer.sign(SOCIAL_EVENT_SIG_DOMAIN, &msg_e1),
        };

        let keys = HashMap::from([(0, key0), (1, key1)]);
        let err_repo = verify_and_decrypt_event(&forged_repo, &keys, signer.verifying_key(), None)
            .unwrap_err();
        assert!(matches!(
            err_repo,
            SocialError::Crypto(CryptoError::AuthenticationFailed)
        ));

        let err_epoch =
            verify_and_decrypt_event(&forged_epoch, &keys, signer.verifying_key(), None)
                .unwrap_err();
        assert!(matches!(
            err_epoch,
            SocialError::Crypto(CryptoError::AuthenticationFailed)
        ));
    }

    #[test]
    fn event_hash_commits_to_all_fields_and_signature() {
        let repo_id = Uuid::new_v4();
        let key = SocialEpochKey::generate(0);
        let signer = HybridSigningKeypair::generate();
        let payload = SocialEventPayload {
            author_display_hint: "alice".into(),
            created_at_unix: 1_766_580_300,
            kind: SocialEventKind::ChatNote {
                message: "hash check".into(),
                mentions: vec![],
            },
        };
        let event =
            create_signed_event(repo_id, &key, 1, None, &payload, &signer, [0x11; 32]).unwrap();
        let base_hash = event.event_hash();

        let mut mod_seq = event.clone();
        mod_seq.seq = 2;
        assert_ne!(base_hash, mod_seq.event_hash());

        let mut mod_sig = event.clone();
        mod_sig.signature.ed25519_sig[0] ^= 0x01;
        assert_ne!(base_hash, mod_sig.event_hash());

        let mut mod_prev = event;
        mod_prev.prev_event_hash = Some([0x22; 32]);
        assert_ne!(base_hash, mod_prev.event_hash());
    }
}
