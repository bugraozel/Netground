//! Hybrid Post-Quantum Cryptography primitives and identity/epoch state for Netground.

use thiserror::Error;

// Retained until downstream tasks consume these dependencies in library modules.
use chrono as _;
use serde_json as _;

pub mod envelope;
pub mod epoch;
pub mod hybrid_kem;
pub mod hybrid_sig;
pub mod identity;
pub mod invite;
pub mod membership;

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
