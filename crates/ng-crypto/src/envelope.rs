//! XChaCha20-Poly1305 AEAD envelopes, canonical AAD framing, and hybrid KEM key wrapping.

use crate::{
    CryptoError, HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey, PROTOCOL_VERSION,
};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Encoded byte length of [`AadContext::to_bytes`].
const AAD_ENCODED_LEN: usize = 2 + 16 + 8 + 1;

/// Domain separation prefix for hybrid KEM key wrapping context.
const KEY_WRAP_CONTEXT_PREFIX: &[u8] = b"netground-v1-key-wrap\0";

/// Domain separation prefix for per-message AEAD subkey derivation.
const AEAD_SUBKEY_PREFIX: &[u8] = b"netground-v1-aead-enc\0";

/// Domain separation prefix for CMT-4 key/context/tag commitment derivation.
const AEAD_COMMITMENT_PREFIX: &[u8] = b"netground-v1-aead-cmt4\0";

/// Poly1305 authentication tag length appended by XChaCha20-Poly1305.
const POLY1305_TAG_LEN: usize = 16;

/// Encoded byte length of [`build_key_wrap_context`].
const KEY_WRAP_CONTEXT_LEN: usize = KEY_WRAP_CONTEXT_PREFIX.len() + AAD_ENCODED_LEN + 32;

/// Object category authenticated inside [`AadContext`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObjectType {
    BlobChunk = 1,
    RepoManifest = 2,
    SocialEvent = 3,
    KeyBag = 4,
    ColdBackup = 5,
    AuditLog = 6,
    ProjectProfiles = 7,
    ProjectProfileRequest = 8,
    ChatModeration = 9,
    ProjectTaskLabels = 10,
    ProjectChatChannels = 11,
    LocalConversation = 12,
    InviteGrant = 13,
    InviteRevocation = 14,
    ChannelEpochBundle = 15,
    ChannelMessage = 16,
    ChannelHistoryBag = 17,
    AttachmentBlob = 18,
    ProfileAvatar = 19,
}

/// Mandatory authenticated associated data binding every ciphertext to its context.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AadContext {
    pub protocol_version: u16,
    pub repo_id: Uuid,
    pub epoch: u64,
    pub object_type: ObjectType,
}

impl AadContext {
    /// Canonical big-endian byte encoding:
    /// `protocol_version (u16 BE) || repo_id (16B) || epoch (u64 BE) || object_type (u8)`.
    pub fn to_bytes(&self) -> [u8; AAD_ENCODED_LEN] {
        let mut out = [0u8; AAD_ENCODED_LEN];
        out[0..2].copy_from_slice(&self.protocol_version.to_be_bytes());
        out[2..18].copy_from_slice(self.repo_id.as_bytes());
        out[18..26].copy_from_slice(&self.epoch.to_be_bytes());
        out[26] = self.object_type as u8;
        out
    }
}

/// Authenticated, key-committing (CMT-4) XChaCha20-Poly1305 ciphertext envelope with its
/// [`AadContext`], 192-bit nonce, and 32-byte BLAKE3 key/context/tag commitment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    pub aad: AadContext,
    pub nonce: [u8; 24],
    pub key_commitment: [u8; 32],
    pub ciphertext: Vec<u8>,
}

/// Seal `plaintext` under `key` with CMT-4 key-committing XChaCha20-Poly1305, a fresh random
/// 24-byte nonce, per-message derived subkey, and mandatory AAD binding `aad.to_bytes()`.
pub fn seal_envelope(
    key: &[u8; 32],
    aad: AadContext,
    plaintext: &[u8],
) -> Result<EncryptedEnvelope, CryptoError> {
    let mut nonce_bytes = [0u8; 24];
    rand::rng().fill(&mut nonce_bytes);

    let aad_bytes = aad.to_bytes();
    let enc_key = derive_per_message_enc_key(key, &nonce_bytes, &aad_bytes);
    let cipher = XChaCha20Poly1305::new((&*enc_key).into());
    let nonce = XNonce::from(nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext,
                aad: &aad_bytes,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    if ciphertext.len() < POLY1305_TAG_LEN {
        return Err(CryptoError::AuthenticationFailed);
    }
    let poly1305_tag = &ciphertext[ciphertext.len() - POLY1305_TAG_LEN..];
    let key_commitment = compute_key_commitment(key, &nonce_bytes, &aad_bytes, poly1305_tag);

    Ok(EncryptedEnvelope {
        aad,
        nonce: nonce_bytes,
        key_commitment,
        ciphertext,
    })
}

/// Open and authenticate `env` under `key`, verifying `env.aad == *expected_aad`,
/// the constant-time CMT-4 `key_commitment`, and the XChaCha20-Poly1305 authentication tag.
pub fn open_envelope(
    key: &[u8; 32],
    expected_aad: &AadContext,
    env: &EncryptedEnvelope,
) -> Result<Vec<u8>, CryptoError> {
    if env.aad != *expected_aad || env.ciphertext.len() < POLY1305_TAG_LEN {
        return Err(CryptoError::AuthenticationFailed);
    }

    let aad_bytes = expected_aad.to_bytes();
    let poly1305_tag = &env.ciphertext[env.ciphertext.len() - POLY1305_TAG_LEN..];
    let expected_commitment = compute_key_commitment(key, &env.nonce, &aad_bytes, poly1305_tag);
    // `blake3::Hash::eq` performs a constant-time comparison.
    if blake3::Hash::from(expected_commitment) != blake3::Hash::from(env.key_commitment) {
        return Err(CryptoError::AuthenticationFailed);
    }

    let enc_key = derive_per_message_enc_key(key, &env.nonce, &aad_bytes);
    let cipher = XChaCha20Poly1305::new((&*enc_key).into());
    let nonce = XNonce::from(env.nonce);
    cipher
        .decrypt(
            &nonce,
            Payload {
                msg: &env.ciphertext,
                aad: &aad_bytes,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)
}

fn derive_per_message_enc_key(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad_bytes: &[u8; AAD_ENCODED_LEN],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(AEAD_SUBKEY_PREFIX);
    hasher.update(nonce);
    hasher.update(aad_bytes);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn compute_key_commitment(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad_bytes: &[u8; AAD_ENCODED_LEN],
    poly1305_tag: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(AEAD_COMMITMENT_PREFIX);
    hasher.update(nonce);
    hasher.update(aad_bytes);
    hasher.update(poly1305_tag);
    *hasher.finalize().as_bytes()
}

/// A 32-byte epoch secret wrapped to a single recipient hybrid KEM public key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedKeySlot {
    pub recipient_key_hash: [u8; 32],
    pub kem_ct: HybridKemCiphertext,
    pub wrapped_key: EncryptedEnvelope,
}

/// Wrap a 32-byte epoch `secret` for `recipient_pk`, binding `protocol_version`,
/// `repo_id`, `epoch`, [`ObjectType::KeyBag`], and `recipient_key_hash` into both
/// the hybrid KEM context and the `ObjectType::KeyBag` envelope.
pub fn wrap_secret_for_recipient(
    repo_id: Uuid,
    epoch: u64,
    recipient_pk: &HybridKemPublicKey,
    secret: &[u8; 32],
) -> Result<WrappedKeySlot, CryptoError> {
    let recipient_key_hash = recipient_pk.key_hash();
    let aad = AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id,
        epoch,
        object_type: ObjectType::KeyBag,
    };
    let kem_context = build_key_wrap_context(&aad.to_bytes(), &recipient_key_hash);
    let (kem_ct, raw_kek) = recipient_pk.encapsulate(&kem_context)?;
    let kek = Zeroizing::new(raw_kek);
    let wrapped_key = seal_envelope(&kek, aad, secret)?;

    Ok(WrappedKeySlot {
        recipient_key_hash,
        kem_ct,
        wrapped_key,
    })
}

/// Unwrap a [`WrappedKeySlot`] using `recipient_kp`, validating `recipient_key_hash`,
/// hybrid KEM context, and `ObjectType::KeyBag` AEAD authentication.
pub fn unwrap_secret(
    repo_id: Uuid,
    epoch: u64,
    recipient_kp: &HybridKemKeypair,
    slot: &WrappedKeySlot,
) -> Result<[u8; 32], CryptoError> {
    let expected_key_hash = recipient_kp.public_key().key_hash();
    if slot.recipient_key_hash != expected_key_hash {
        return Err(CryptoError::AuthenticationFailed);
    }

    let expected_aad = AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id,
        epoch,
        object_type: ObjectType::KeyBag,
    };
    let kem_context = build_key_wrap_context(&expected_aad.to_bytes(), &expected_key_hash);
    let kek = Zeroizing::new(recipient_kp.decapsulate(&slot.kem_ct, &kem_context)?);
    let plaintext = Zeroizing::new(open_envelope(&kek, &expected_aad, &slot.wrapped_key)?);

    let secret: [u8; 32] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(secret)
}

fn build_key_wrap_context(
    aad_bytes: &[u8; AAD_ENCODED_LEN],
    recipient_key_hash: &[u8; 32],
) -> [u8; KEY_WRAP_CONTEXT_LEN] {
    let mut ctx = [0u8; KEY_WRAP_CONTEXT_LEN];
    let p_len = KEY_WRAP_CONTEXT_PREFIX.len();
    ctx[..p_len].copy_from_slice(KEY_WRAP_CONTEXT_PREFIX);
    ctx[p_len..p_len + AAD_ENCODED_LEN].copy_from_slice(aad_bytes);
    ctx[p_len + AAD_ENCODED_LEN..].copy_from_slice(recipient_key_hash);
    ctx
}
