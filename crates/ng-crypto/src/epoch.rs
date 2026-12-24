//! Separated VCS and Social epoch keys, keyed deduplication, and history access policies.

use core::fmt;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const VCS_BLOB_ENC_LABEL: &[u8] = b"ng-v1-blob-enc";
const VCS_MANIFEST_ENC_LABEL: &[u8] = b"ng-v1-manifest-enc";
const VCS_DEDUP_MAC_LABEL: &[u8] = b"ng-v1-dedup-mac";
const SOCIAL_ENC_LABEL: &[u8] = b"ng-v1-social-enc";

/// Root epoch key for repository code objects, manifests, and keyed deduplication (`VCS_REK_e`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct VcsEpochKey {
    pub epoch: u64,
    secret: [u8; 32],
}

impl VcsEpochKey {
    /// Generate a fresh random VCS epoch key for `epoch` using the OS-seeded CSPRNG.
    pub fn generate(epoch: u64) -> Self {
        let mut secret = [0u8; 32];
        rand::rng().fill(&mut secret);
        Self { epoch, secret }
    }

    /// Construct a VCS epoch key from an explicit epoch number and 32-byte secret.
    pub fn from_secret(epoch: u64, secret: [u8; 32]) -> Self {
        Self { epoch, secret }
    }

    /// Borrow the raw 32-byte epoch secret (e.g., for wrapping in a keybag).
    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Derive the domain-separated key for encrypting repository blob chunks.
    pub fn blob_enc_key(&self) -> [u8; 32] {
        *blake3::keyed_hash(&self.secret, VCS_BLOB_ENC_LABEL).as_bytes()
    }

    /// Derive the domain-separated key for encrypting repository manifests.
    pub fn manifest_enc_key(&self) -> [u8; 32] {
        *blake3::keyed_hash(&self.secret, VCS_MANIFEST_ENC_LABEL).as_bytes()
    }

    /// Derive the domain-separated key for keyed blob deduplication MACs.
    pub fn dedup_mac_key(&self) -> [u8; 32] {
        *blake3::keyed_hash(&self.secret, VCS_DEDUP_MAC_LABEL).as_bytes()
    }

    /// Compute the keyed deduplication identifier for `plaintext_chunk`.
    pub fn compute_blob_id(&self, plaintext_chunk: &[u8]) -> [u8; 32] {
        let mac_key = Zeroizing::new(self.dedup_mac_key());
        *blake3::keyed_hash(&mac_key, plaintext_chunk).as_bytes()
    }
}

impl fmt::Debug for VcsEpochKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VcsEpochKey")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Root epoch key for repository social feed events and reviews (`SOCIAL_REK_e`).
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct SocialEpochKey {
    pub epoch: u64,
    secret: [u8; 32],
}

impl SocialEpochKey {
    /// Generate a fresh random Social epoch key for `epoch` using the OS-seeded CSPRNG.
    pub fn generate(epoch: u64) -> Self {
        let mut secret = [0u8; 32];
        rand::rng().fill(&mut secret);
        Self { epoch, secret }
    }

    /// Construct a Social epoch key from an explicit epoch number and 32-byte secret.
    pub fn from_secret(epoch: u64, secret: [u8; 32]) -> Self {
        Self { epoch, secret }
    }

    /// Borrow the raw 32-byte epoch secret (e.g., for wrapping in a keybag).
    pub fn secret_bytes(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Derive the domain-separated key for encrypting social feed events.
    pub fn social_enc_key(&self) -> [u8; 32] {
        *blake3::keyed_hash(&self.secret, SOCIAL_ENC_LABEL).as_bytes()
    }
}

impl fmt::Debug for SocialEpochKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SocialEpochKey")
            .field("epoch", &self.epoch)
            .finish_non_exhaustive()
    }
}

/// Admin-controlled policy governing historical social feed visibility for newly invited members.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SocialHistoryPolicy {
    #[default]
    FromJoin,
    Full,
}

/// Admin-controlled policy governing historical VCS code visibility for newly invited members.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum CodeHistoryPolicy {
    #[default]
    Full,
    FreshBaseline,
}
