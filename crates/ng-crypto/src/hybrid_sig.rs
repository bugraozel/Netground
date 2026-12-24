//! Hybrid Post-Quantum Digital Signatures: Ed25519 + NIST FIPS 204 ML-DSA-65.

use crate::CryptoError;
use core::fmt;
use ed25519_dalek::{
    Signature as Ed25519Signature, Signer as _, SigningKey as Ed25519SigningKey,
    VerifyingKey as Ed25519VerifyingKey,
};
use ml_dsa::{
    EncodedSignature as MlDsaEncodedSignature, EncodedVerifyingKey as MlDsaEncodedVerifyingKey,
    MlDsa65, Seed as MlDsaSeed, Signature as MlDsaSignature, SigningKey as MlDsaSigningKey,
    Verifier as _, VerifyingKey as MlDsaVerifyingKey,
};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Public verifying key for hybrid Ed25519 + ML-DSA-65 signatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridVerifyingKey {
    pub ed25519_vk: [u8; 32],
    pub mldsa_vk: Vec<u8>,
}

impl HybridVerifyingKey {
    /// Validate that both the Ed25519 and ML-DSA-65 verifying keys decode cleanly.
    pub fn validate(&self) -> Result<(), CryptoError> {
        let _ = self.decode_keys()?;
        Ok(())
    }

    /// Verify a hybrid signature over `BLAKE3(domain || 0x00 || msg)`.
    ///
    /// BOTH Ed25519 (strict) and ML-DSA-65 MUST succeed for this to return `Ok(())`.
    pub fn verify(
        &self,
        domain: &str,
        msg: &[u8],
        sig: &HybridSignature,
    ) -> Result<(), CryptoError> {
        let (ed_vk, mldsa_vk) = self.decode_keys()?;

        let ed_sig_bytes: [u8; 64] = sig
            .ed25519_sig
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidSignature)?;
        let ed_sig = Ed25519Signature::from_bytes(&ed_sig_bytes);

        let mldsa_sig_enc = MlDsaEncodedSignature::<MlDsa65>::try_from(sig.mldsa_sig.as_slice())
            .map_err(|_| CryptoError::InvalidSignature)?;
        let mldsa_sig = MlDsaSignature::<MlDsa65>::decode(&mldsa_sig_enc)
            .ok_or(CryptoError::InvalidSignature)?;

        let digest = domain_separated_digest(domain, msg);
        ed_vk
            .verify_strict(&digest, &ed_sig)
            .map_err(|_| CryptoError::InvalidSignature)?;
        mldsa_vk
            .verify(&digest, &mldsa_sig)
            .map_err(|_| CryptoError::InvalidSignature)?;
        Ok(())
    }

    fn decode_keys(
        &self,
    ) -> Result<(Ed25519VerifyingKey, MlDsaVerifyingKey<MlDsa65>), CryptoError> {
        let ed_vk = Ed25519VerifyingKey::from_bytes(&self.ed25519_vk)
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        // Reject non-canonical encodings (y >= p) that curve25519-dalek silently reduces mod p,
        // as well as small-order (weak) points such as the identity point.
        if ed_vk.as_bytes() != &self.ed25519_vk || ed_vk.is_weak() {
            return Err(CryptoError::InvalidKeyLength);
        }
        let mldsa_vk_enc = MlDsaEncodedVerifyingKey::<MlDsa65>::try_from(self.mldsa_vk.as_slice())
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        let mldsa_vk = MlDsaVerifyingKey::<MlDsa65>::decode(&mldsa_vk_enc);
        Ok((ed_vk, mldsa_vk))
    }

    pub(crate) fn feed_canonical_bytes(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.ed25519_vk);
        let len = u32::try_from(self.mldsa_vk.len()).unwrap_or(u32::MAX);
        hasher.update(&len.to_le_bytes());
        hasher.update(&self.mldsa_vk);
    }
}

/// Hybrid digital signature containing both Ed25519 and ML-DSA-65 signatures.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridSignature {
    pub ed25519_sig: Vec<u8>,
    pub mldsa_sig: Vec<u8>,
}

/// Secret signing keypair for hybrid Ed25519 + ML-DSA-65 signatures.
///
/// Stores the 32-byte Ed25519 seed and 32-byte FIPS 204 ML-DSA-65 seed.
/// All secret material is zeroized on drop.
#[derive(Clone)]
pub struct HybridSigningKeypair {
    ed25519_seed: [u8; 32],
    mldsa_seed: [u8; 32],
    verifying_key: HybridVerifyingKey,
}

impl HybridSigningKeypair {
    /// Generate a fresh hybrid signing keypair using the OS CSPRNG.
    pub fn generate() -> Self {
        let mut ed25519_seed = Zeroizing::new([0u8; 32]);
        let mut mldsa_seed = Zeroizing::new([0u8; 32]);
        let mut rng = rand::rng();
        rng.fill(&mut *ed25519_seed);
        rng.fill(&mut *mldsa_seed);
        Self::from_seeds(*ed25519_seed, *mldsa_seed)
    }

    fn from_seeds(ed25519_seed: [u8; 32], mldsa_seed: [u8; 32]) -> Self {
        let ed_sk = Ed25519SigningKey::from_bytes(&ed25519_seed);
        let ed25519_vk = ed_sk.verifying_key().to_bytes();

        let mldsa_seed_arr = MlDsaSeed::from(mldsa_seed);
        let mldsa_sk = MlDsaSigningKey::<MlDsa65>::from_seed(&mldsa_seed_arr);
        let mldsa_vk = mldsa_sk.as_ref().encode().as_slice().to_vec();

        Self {
            ed25519_seed,
            mldsa_seed,
            verifying_key: HybridVerifyingKey {
                ed25519_vk,
                mldsa_vk,
            },
        }
    }

    /// Borrow the verifying key corresponding to this signing keypair.
    pub fn verifying_key(&self) -> &HybridVerifyingKey {
        &self.verifying_key
    }

    /// Sign `BLAKE3(domain || 0x00 || msg)` with BOTH Ed25519 and ML-DSA-65.
    pub fn sign(&self, domain: &str, msg: &[u8]) -> HybridSignature {
        let digest = domain_separated_digest(domain, msg);
        let ed_sk = Ed25519SigningKey::from_bytes(&self.ed25519_seed);
        let ed25519_sig = ed_sk.sign(&digest).to_bytes().to_vec();

        let mldsa_seed_arr = MlDsaSeed::from(self.mldsa_seed);
        let mldsa_sk = MlDsaSigningKey::<MlDsa65>::from_seed(&mldsa_seed_arr);
        let mldsa_sig = mldsa_sk.sign(&digest).encode().as_slice().to_vec();

        HybridSignature {
            ed25519_sig,
            mldsa_sig,
        }
    }

    pub(crate) fn to_secret_bytes(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0u8; 64]);
        out[..32].copy_from_slice(&self.ed25519_seed);
        out[32..].copy_from_slice(&self.mldsa_seed);
        out
    }

    pub(crate) fn from_secret_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != 64 {
            return Err(CryptoError::InvalidKeyLength);
        }
        let mut ed25519_seed = Zeroizing::new([0u8; 32]);
        let mut mldsa_seed = Zeroizing::new([0u8; 32]);
        ed25519_seed.copy_from_slice(&bytes[..32]);
        mldsa_seed.copy_from_slice(&bytes[32..]);
        Ok(Self::from_seeds(*ed25519_seed, *mldsa_seed))
    }
}

impl Zeroize for HybridSigningKeypair {
    fn zeroize(&mut self) {
        self.ed25519_seed.zeroize();
        self.mldsa_seed.zeroize();
    }
}

impl Drop for HybridSigningKeypair {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for HybridSigningKeypair {}

impl fmt::Debug for HybridSigningKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridSigningKeypair")
            .field("verifying_key", &self.verifying_key)
            .finish_non_exhaustive()
    }
}

fn domain_separated_digest(domain: &str, msg: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain.as_bytes());
    hasher.update(&[0x00]);
    hasher.update(msg);
    *hasher.finalize().as_bytes()
}
