//! Hybrid Post-Quantum Key Encapsulation Mechanism: X25519 + NIST FIPS 203 ML-KEM-768.

use crate::CryptoError;
use core::fmt;
use ml_kem::{
    kem::{Decapsulate, Encapsulate, KeyExport},
    Ciphertext, DecapsulationKey768, EncapsulationKey768, MlKem768, Seed,
};
use rand::RngExt;
use serde::{Deserialize, Serialize};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Domain separation context for combining X25519 and ML-KEM-768 shared secrets.
pub const HYBRID_KEM_KDF_CONTEXT: &str = "netground-v1-hybrid-kem";

/// Public key for hybrid X25519 + ML-KEM-768 encapsulation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridKemPublicKey {
    pub x25519_pk: [u8; 32],
    pub mlkem_ek: Vec<u8>,
}

impl HybridKemPublicKey {
    /// Encapsulate a fresh 32-byte hybrid shared secret bound to `context`.
    pub fn encapsulate(
        &self,
        context: &[u8],
    ) -> Result<(HybridKemCiphertext, [u8; 32]), CryptoError> {
        let ek_bytes = ml_kem::Key::<EncapsulationKey768>::try_from(self.mlkem_ek.as_slice())
            .map_err(|_| CryptoError::InvalidKeyLength)?;
        let mlkem_ek =
            EncapsulationKey768::new(&ek_bytes).map_err(|_| CryptoError::InvalidKeyLength)?;

        let recipient_x25519 = X25519PublicKey::from(self.x25519_pk);
        let ephemeral_sk = EphemeralSecret::random();
        let ephemeral_pk = X25519PublicKey::from(&ephemeral_sk);
        let x25519_ss = ephemeral_sk.diffie_hellman(&recipient_x25519);
        if !x25519_ss.was_contributory() {
            return Err(CryptoError::KemFailure);
        }

        let (mlkem_ct, mut mlkem_ss) = mlkem_ek.encapsulate();
        let mlkem_ss_bytes: Zeroizing<[u8; 32]> = Zeroizing::new(
            mlkem_ss
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::KemFailure)?,
        );
        mlkem_ss.as_mut_slice().zeroize();

        let ephemeral_pk_bytes = ephemeral_pk.to_bytes();
        let mlkem_ct_bytes = mlkem_ct.as_slice();
        let shared_secret = derive_hybrid_secret(
            x25519_ss.as_bytes(),
            &mlkem_ss_bytes,
            &ephemeral_pk_bytes,
            &self.x25519_pk,
            mlkem_ct_bytes,
            context,
        );
        let ct = HybridKemCiphertext {
            x25519_ephemeral_pk: ephemeral_pk_bytes,
            mlkem_ct: mlkem_ct_bytes.to_vec(),
        };
        Ok((ct, shared_secret))
    }

    /// Compute a deterministic, domain-separated 32-byte hash of this KEM public key.
    pub fn key_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"netground-v1-kem-pubkey-hash\0");
        self.feed_canonical_bytes(&mut hasher);
        *hasher.finalize().as_bytes()
    }

    pub(crate) fn feed_canonical_bytes(&self, hasher: &mut blake3::Hasher) {
        hasher.update(&self.x25519_pk);
        let len = u32::try_from(self.mlkem_ek.len()).unwrap_or(u32::MAX);
        hasher.update(&len.to_le_bytes());
        hasher.update(&self.mlkem_ek);
    }
}

/// Ciphertext produced by [`HybridKemPublicKey::encapsulate`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HybridKemCiphertext {
    pub x25519_ephemeral_pk: [u8; 32],
    pub mlkem_ct: Vec<u8>,
}

/// Secret keypair for hybrid X25519 + ML-KEM-768 decapsulation.
///
/// Stores the compact 32-byte X25519 secret scalar and 64-byte FIPS 203 ML-KEM-768 seed.
/// All secret material is zeroized on drop.
#[derive(Clone)]
pub struct HybridKemKeypair {
    x25519_sk: [u8; 32],
    mlkem_seed: [u8; 64],
    public_key: HybridKemPublicKey,
}

impl HybridKemKeypair {
    /// Generate a fresh hybrid KEM keypair using the OS CSPRNG.
    pub fn generate() -> Self {
        let mut x25519_sk = Zeroizing::new([0u8; 32]);
        let mut mlkem_seed = Zeroizing::new([0u8; 64]);
        let mut rng = rand::rng();
        rng.fill(&mut *x25519_sk);
        rng.fill(&mut *mlkem_seed);
        Self::from_seeds(*x25519_sk, *mlkem_seed)
    }

    fn from_seeds(x25519_sk: [u8; 32], mlkem_seed: [u8; 64]) -> Self {
        let x25519_static = StaticSecret::from(x25519_sk);
        let x25519_pk = X25519PublicKey::from(&x25519_static).to_bytes();

        let mlkem_dk = DecapsulationKey768::from_seed(Seed::from(mlkem_seed));
        let mlkem_ek = mlkem_dk.encapsulation_key().to_bytes().as_slice().to_vec();

        Self {
            x25519_sk,
            mlkem_seed,
            public_key: HybridKemPublicKey {
                x25519_pk,
                mlkem_ek,
            },
        }
    }

    /// Borrow the public encapsulation key corresponding to this keypair.
    pub fn public_key(&self) -> &HybridKemPublicKey {
        &self.public_key
    }

    /// Decapsulate `ct` into the 32-byte hybrid shared secret bound to `context`.
    ///
    /// Returns [`CryptoError::InvalidKeyLength`] on malformed ciphertext length and
    /// [`CryptoError::KemFailure`] if the ephemeral X25519 public key is non-contributory.
    /// Tampered ML-KEM ciphertexts undergo FIPS 203 implicit rejection, yielding an
    /// uncorrelated pseudorandom shared secret.
    pub fn decapsulate(
        &self,
        ct: &HybridKemCiphertext,
        context: &[u8],
    ) -> Result<[u8; 32], CryptoError> {
        let mlkem_ct = Ciphertext::<MlKem768>::try_from(ct.mlkem_ct.as_slice())
            .map_err(|_| CryptoError::InvalidKeyLength)?;

        let x25519_static = StaticSecret::from(self.x25519_sk);
        let ephemeral_pk = X25519PublicKey::from(ct.x25519_ephemeral_pk);
        let x25519_ss = x25519_static.diffie_hellman(&ephemeral_pk);
        if !x25519_ss.was_contributory() {
            return Err(CryptoError::KemFailure);
        }

        let mlkem_dk = DecapsulationKey768::from_seed(Seed::from(self.mlkem_seed));
        let mut mlkem_ss = mlkem_dk.decapsulate(&mlkem_ct);
        let mlkem_ss_bytes: Zeroizing<[u8; 32]> = Zeroizing::new(
            mlkem_ss
                .as_slice()
                .try_into()
                .map_err(|_| CryptoError::KemFailure)?,
        );
        mlkem_ss.as_mut_slice().zeroize();

        Ok(derive_hybrid_secret(
            x25519_ss.as_bytes(),
            &mlkem_ss_bytes,
            &ct.x25519_ephemeral_pk,
            &self.public_key.x25519_pk,
            ct.mlkem_ct.as_slice(),
            context,
        ))
    }

    pub(crate) fn to_secret_bytes(&self) -> Zeroizing<[u8; 96]> {
        let mut out = Zeroizing::new([0u8; 96]);
        out[..32].copy_from_slice(&self.x25519_sk);
        out[32..].copy_from_slice(&self.mlkem_seed);
        out
    }

    pub(crate) fn from_secret_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != 96 {
            return Err(CryptoError::InvalidKeyLength);
        }
        let mut x25519_sk = Zeroizing::new([0u8; 32]);
        let mut mlkem_seed = Zeroizing::new([0u8; 64]);
        x25519_sk.copy_from_slice(&bytes[..32]);
        mlkem_seed.copy_from_slice(&bytes[32..]);
        Ok(Self::from_seeds(*x25519_sk, *mlkem_seed))
    }
}

impl Zeroize for HybridKemKeypair {
    fn zeroize(&mut self) {
        self.x25519_sk.zeroize();
        self.mlkem_seed.zeroize();
    }
}

impl Drop for HybridKemKeypair {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for HybridKemKeypair {}

impl fmt::Debug for HybridKemKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HybridKemKeypair")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

fn derive_hybrid_secret(
    x25519_ss: &[u8; 32],
    mlkem_ss: &[u8; 32],
    ephemeral_x25519_pk: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
    mlkem_ct: &[u8],
    context: &[u8],
) -> [u8; 32] {
    let capacity = 32 * 4 + 8 + mlkem_ct.len() + 8 + context.len();
    let mut material = Zeroizing::new(Vec::with_capacity(capacity));
    material.extend_from_slice(x25519_ss);
    material.extend_from_slice(mlkem_ss);
    material.extend_from_slice(ephemeral_x25519_pk);
    material.extend_from_slice(recipient_x25519_pk);
    material.extend_from_slice(&(mlkem_ct.len() as u64).to_le_bytes());
    material.extend_from_slice(mlkem_ct);
    material.extend_from_slice(&(context.len() as u64).to_le_bytes());
    material.extend_from_slice(context);
    blake3::derive_key(HYBRID_KEM_KDF_CONTEXT, &material)
}
