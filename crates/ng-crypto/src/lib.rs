//! Hybrid Post-Quantum Cryptography primitives and identity/epoch state for Netground.

use thiserror::Error;

// Retained until downstream tasks consume these dependencies in library modules.
use chrono as _;
use serde_json as _;

pub mod attachment;
pub mod avatar;
pub mod envelope;
pub mod epoch;
pub mod hybrid_kem;
pub mod hybrid_sig;
pub mod identity;
pub mod invite;
pub mod membership;
pub mod private_channel;

pub use attachment::{
    clean_attachment_filename, open_attachment_chunks, seal_attachment_chunks, sniff_mime,
    validate_attachment_filename, AllowedMime, AttachmentChunkRef, AttachmentMeta,
    AttachmentScopeKey, MAX_ATTACHMENTS_PER_MESSAGE, MAX_ATTACHMENT_BYTES,
    MAX_ATTACHMENT_CHUNK_BYTES, MAX_ATTACHMENT_NAME_CHARS, MAX_INLINE_PREVIEW_BYTES,
};
pub use avatar::{
    open_profile_avatar, sanitize_and_validate_avatar, seal_profile_avatar, ProfileAvatarMeta,
    SanitizedAvatar, SealedAvatar, MAX_AVATAR_BYTES, MAX_AVATAR_DIM,
};
pub use envelope::{
    open_envelope, seal_envelope, unwrap_secret, wrap_secret_for_recipient, AadContext,
    EncryptedEnvelope, ObjectType, WrappedKeySlot,
};
pub use epoch::{CodeHistoryPolicy, SocialEpochKey, SocialHistoryPolicy, VcsEpochKey};
pub use hybrid_kem::{HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey};
pub use hybrid_sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
pub use identity::{
    format_safety_number, Argon2Params, DeviceIdentity, DevicePublicBundle, RecoveryKit,
    UserPublicBundle, UserRootIdentity,
};
pub use invite::{
    check_invite_grant_usable, create_invite_grant, create_invite_revocation, verify_invite_grant,
    verify_invite_revocation, InviteRevocation, InviteRevocationReason, SignedInviteGrant,
    INVITE_GRANT_SIG_DOMAIN, INVITE_REVOCATION_SIG_DOMAIN, MAX_INVITE_NOTE_CHARS,
    MAX_INVITE_TTL_SECS, MAX_INVITE_USES,
};
pub use membership::{
    create_initial_epoch, rotate_epoch, unwrap_epoch_keys_for_member, verify_epoch_bundle,
    EpochBundle, MemberEntry, RepoPolicy, Role, EPOCH_TRANSITION_SIG_DOMAIN,
};
pub use private_channel::{
    create_private_channel_epoch, open_private_channel_message, open_private_channel_metadata,
    rotate_private_channel_epoch, seal_private_channel_message, unwrap_channel_epoch_keys,
    validate_private_channel_id, verify_channel_epoch_bundle, ChannelEpochBundle, ChannelEpochKey,
    PrivateChannelMetadata, CHANNEL_EPOCH_SIG_DOMAIN, MAX_PRIVATE_CHANNEL_ID_LEN,
    MAX_PRIVATE_CHANNEL_TITLE_CHARS, MAX_PRIVATE_CHANNEL_TOPIC_CHARS,
};

pub const PROTOCOL_VERSION: u16 = 1;

/// Errors returned by Netground cryptographic operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CryptoError {
    #[error("AEAD authentication failed")]
    AuthenticationFailed,
    #[error("invalid hybrid signature")]
    InvalidSignature,
    #[error("invalid key length or encoding")]
    InvalidKeyLength,
    #[error("hybrid KEM operation failed")]
    KemFailure,
    #[error("key derivation failed")]
    KdfError,
    #[error("failed to decrypt recovery kit")]
    RecoveryDecryptFailed,
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("invalid epoch transition: {0}")]
    InvalidTransition(String),
}
