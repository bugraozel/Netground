//! Encrypted team social feed DAG (CommitPing, ChatNote, ReviewComment) for Netground.

use ng_crypto::CryptoError;
use thiserror::Error;

// Retained until downstream tasks or timestamps consume `chrono` in `ng-social`.
use chrono as _;

pub mod events;

pub use events::{
    create_signed_event, role_allows_event, verify_and_decrypt_event, verify_event_signature,
    ChatChannelChange, InviteCarryRecord, InviteLedgerChange, PrivateChannelAttachmentPayload,
    PrivateChannelMessagePayload, ReviewStatus, SignedSocialEvent, SocialEventKind,
    SocialEventPayload, TaskLabel, TaskLabelChange, SOCIAL_EVENT_SIG_DOMAIN,
};

pub const SOCIAL_PROTOCOL_VERSION: u8 = 1;

/// Errors returned by Netground social event feed operations.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum SocialError {
    #[error("crypto error: {0}")]
    Crypto(#[from] CryptoError),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("broken social event chain")]
    BrokenChain,
    #[error("social event epoch mismatch: expected {expected}, got {actual}")]
    EventEpochMismatch { expected: u64, actual: u64 },
}
