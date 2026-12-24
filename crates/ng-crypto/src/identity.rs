//! User root identities, device identities, safety numbers, and Argon2id Recovery Kit.

use crate::hybrid_kem::{HybridKemKeypair, HybridKemPublicKey};
use crate::hybrid_sig::{HybridSigningKeypair, HybridVerifyingKey};
use crate::CryptoError;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    aead::{Aead, Payload},
    KeyInit, XChaCha20Poly1305, XNonce,
};
use core::fmt;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const RECOVERY_KIT_MAGIC: &[u8; 4] = b"NGRK";
const RECOVERY_KIT_VERSION: u8 = 1;
const RECOVERY_KIT_AAD_PREFIX: &[u8] = b"netground-v1-recovery-kit";
const RECOVERY_SALT_LEN: usize = 16;
const RECOVERY_NONCE_LEN: usize = 24;
const RECOVERY_HEADER_LEN: usize = 4 + 1 + 4 + 4 + 4 + RECOVERY_SALT_LEN + RECOVERY_NONCE_LEN;
const RECOVERY_TAG_LEN: usize = 16;
const RECOVERY_PLAINTEXT_LEN: usize = 64 + 96;

const MIN_RECOVERY_M_COST_KIB: u32 = 8; // Minimum Argon2id memory floor (8 KiB)
const MIN_RECOVERY_T_COST: u32 = 1;
const MIN_RECOVERY_P_COST: u32 = 1;

const MAX_RECOVERY_M_COST_KIB: u32 = 262_144; // 256 MiB upper DoS cap
const MAX_RECOVERY_T_COST: u32 = 10;
const MAX_RECOVERY_P_COST: u32 = 8;

/// Public identity bundle for a Netground user root identity.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPublicBundle {
    pub signing_vk: HybridVerifyingKey,
    pub recovery_kem_pk: HybridKemPublicKey,
}

impl UserPublicBundle {
    /// Compute the opaque 32-byte `pubkey_hash` used by `ng-server` and safety numbers.
    pub fn pubkey_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"netground-v1-user-pubkey-hash\0");
        self.signing_vk.feed_canonical_bytes(&mut hasher);
        self.recovery_kem_pk.feed_canonical_bytes(&mut hasher);
        *hasher.finalize().as_bytes()
    }
}

/// Long-term user root identity containing both hybrid signing and hybrid recovery KEM keys.
#[derive(Clone)]
pub struct UserRootIdentity {
    pub signing: HybridSigningKeypair,
    pub recovery_kem: HybridKemKeypair,
}

impl UserRootIdentity {
    /// Generate a fresh root identity using the OS CSPRNG.
    pub fn generate() -> Self {
        Self {
            signing: HybridSigningKeypair::generate(),
            recovery_kem: HybridKemKeypair::generate(),
        }
    }

    /// Return the opaque 32-byte `pubkey_hash` identifying this user root identity.
    pub fn pubkey_hash(&self) -> [u8; 32] {
        self.public_bundle().pubkey_hash()
    }

    /// Export the public half of this root identity.
    pub fn public_bundle(&self) -> UserPublicBundle {
        UserPublicBundle {
            signing_vk: self.signing.verifying_key().clone(),
            recovery_kem_pk: self.recovery_kem.public_key().clone(),
        }
    }

    /// Serialize the root identity's secret seeds (160 bytes) for OS keychain storage.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; RECOVERY_PLAINTEXT_LEN]> {
        let sig_bytes = self.signing.to_secret_bytes();
        let kem_bytes = self.recovery_kem.to_secret_bytes();
        let mut out = Zeroizing::new([0u8; RECOVERY_PLAINTEXT_LEN]);
        out[..64].copy_from_slice(&*sig_bytes);
        out[64..].copy_from_slice(&*kem_bytes);
        out
    }

    /// Restore a root identity from its 160-byte serialized secret seeds.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != RECOVERY_PLAINTEXT_LEN {
            return Err(CryptoError::InvalidKeyLength);
        }
        let signing = HybridSigningKeypair::from_secret_bytes(&bytes[..64])?;
        let recovery_kem = HybridKemKeypair::from_secret_bytes(&bytes[64..])?;
        Ok(Self {
            signing,
            recovery_kem,
        })
    }
}

impl Zeroize for UserRootIdentity {
    fn zeroize(&mut self) {
        self.signing.zeroize();
        self.recovery_kem.zeroize();
    }
}

impl Drop for UserRootIdentity {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for UserRootIdentity {}

impl fmt::Debug for UserRootIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserRootIdentity")
            .field("pubkey_hash", &self.pubkey_hash())
            .finish_non_exhaustive()
    }
}

/// Public identity bundle for a user's device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicePublicBundle {
    pub device_id: Uuid,
    pub signing_vk: HybridVerifyingKey,
    pub kem_pk: HybridKemPublicKey,
}

/// Per-device identity holding hybrid signing and hybrid KEM keypairs.
#[derive(Clone)]
pub struct DeviceIdentity {
    pub device_id: Uuid,
    pub signing: HybridSigningKeypair,
    pub kem: HybridKemKeypair,
}

impl DeviceIdentity {
    /// Generate a fresh device identity with a random UUID v4 identifier.
    pub fn generate() -> Self {
        Self {
            device_id: Uuid::new_v4(),
            signing: HybridSigningKeypair::generate(),
            kem: HybridKemKeypair::generate(),
        }
    }

    /// Export the public half of this device identity.
    pub fn public_bundle(&self) -> DevicePublicBundle {
        DevicePublicBundle {
            device_id: self.device_id,
            signing_vk: self.signing.verifying_key().clone(),
            kem_pk: self.kem.public_key().clone(),
        }
    }

    /// Serialize the device identity's UUID and secret seeds (176 bytes) for OS keychain storage.
    pub fn to_secret_bytes(&self) -> Zeroizing<[u8; 16 + RECOVERY_PLAINTEXT_LEN]> {
        let sig_bytes = self.signing.to_secret_bytes();
        let kem_bytes = self.kem.to_secret_bytes();
        let mut out = Zeroizing::new([0u8; 16 + RECOVERY_PLAINTEXT_LEN]);
        out[..16].copy_from_slice(self.device_id.as_bytes());
        out[16..80].copy_from_slice(&*sig_bytes);
        out[80..].copy_from_slice(&*kem_bytes);
        out
    }

    /// Derive a domain-separated 32-byte local-only subkey from this device's secret bytes
    /// using BLAKE3 key derivation so raw device key material stays inside `ng-crypto`.
    pub fn derive_local_subkey(&self, domain: &str) -> Zeroizing<[u8; 32]> {
        let secret = self.to_secret_bytes();
        Zeroizing::new(blake3::derive_key(domain, secret.as_slice()))
    }

    /// Restore a device identity from its 176-byte serialized UUID and secret seeds.
    pub fn from_secret_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() != 16 + RECOVERY_PLAINTEXT_LEN {
            return Err(CryptoError::InvalidKeyLength);
        }
        let device_id =
            Uuid::from_slice(&bytes[..16]).map_err(|_| CryptoError::InvalidKeyLength)?;
        let signing = HybridSigningKeypair::from_secret_bytes(&bytes[16..80])?;
        let kem = HybridKemKeypair::from_secret_bytes(&bytes[80..])?;
        Ok(Self {
            device_id,
            signing,
            kem,
        })
    }
}

impl Zeroize for DeviceIdentity {
    fn zeroize(&mut self) {
        self.signing.zeroize();
        self.kem.zeroize();
    }
}

impl Drop for DeviceIdentity {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for DeviceIdentity {}

impl fmt::Debug for DeviceIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceIdentity")
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

/// Compute an order-independent, 12-group 5-digit human-verifiable safety number.
pub fn format_safety_number(a: &UserPublicBundle, b: &UserPublicBundle) -> String {
    let ha = a.pubkey_hash();
    let hb = b.pubkey_hash();
    let (first, second) = if ha <= hb { (ha, hb) } else { (hb, ha) };

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"netground-v1-safety-number\0");
    hasher.update(&first);
    hasher.update(&second);

    let mut wide = [0u8; 96]; // 12 * 8 bytes for negligible modulo bias
    hasher.finalize_xof().fill(&mut wide);

    let mut groups = Vec::with_capacity(12);
    for chunk in wide.as_chunks::<8>().0 {
        let value = u64::from_be_bytes(*chunk) % 100_000;
        groups.push(format!("{value:05}"));
    }
    groups.join(" ")
}

/// Argon2id parameters stored in the authenticated header of a sealed [`RecoveryKit`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Argon2Params {
    /// Production Argon2id defaults: 64 MiB memory, 3 iterations, 1 lane.
    pub const fn production() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 1,
        }
    }

    fn to_argon2_params(&self) -> Result<Params, CryptoError> {
        if self.m_cost_kib < MIN_RECOVERY_M_COST_KIB
            || self.m_cost_kib > MAX_RECOVERY_M_COST_KIB
            || self.t_cost < MIN_RECOVERY_T_COST
            || self.t_cost > MAX_RECOVERY_T_COST
            || self.p_cost < MIN_RECOVERY_P_COST
            || self.p_cost > MAX_RECOVERY_P_COST
        {
            return Err(CryptoError::KdfError);
        }
        Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(32))
            .map_err(|_| CryptoError::KdfError)
    }
}

/// Offline Argon2id + XChaCha20-Poly1305 sealed backup of a [`UserRootIdentity`].
pub struct RecoveryKit;

impl RecoveryKit {
    /// Seal `root` using strong production Argon2id parameters (64 MiB, t=3, p=1)
    /// and XChaCha20-Poly1305 authenticated encryption.
    pub fn seal(root: &UserRootIdentity, passphrase: &str) -> Result<Vec<u8>, CryptoError> {
        Self::seal_with_params(root, passphrase, &Argon2Params::production())
    }

    /// Seal `root` with caller-supplied Argon2id parameters recorded in the
    /// authenticated header so [`RecoveryKit::open`] reads them automatically.
    ///
    /// Production callers should prefer [`RecoveryKit::seal`], which unconditionally
    /// uses the 64 MiB (`t=3, p=1`) defaults. Custom parameters must stay within the
    /// minimum safety floor (`m >= 8 KiB, t >= 1, p >= 1`) and upper DoS caps
    /// (`m <= 256 MiB, t <= 10, p <= 8`).
    pub fn seal_with_params(
        root: &UserRootIdentity,
        passphrase: &str,
        params: &Argon2Params,
    ) -> Result<Vec<u8>, CryptoError> {
        let a2_params = params.to_argon2_params()?;
        let mut salt = [0u8; RECOVERY_SALT_LEN];
        let mut nonce_bytes = [0u8; RECOVERY_NONCE_LEN];
        let mut rng = rand::rng();
        rng.fill(&mut salt);
        rng.fill(&mut nonce_bytes);

        let key = derive_recovery_key(passphrase, &salt, a2_params)?;

        let mut header = Vec::with_capacity(RECOVERY_HEADER_LEN);
        header.extend_from_slice(RECOVERY_KIT_MAGIC);
        header.push(RECOVERY_KIT_VERSION);
        header.extend_from_slice(&params.m_cost_kib.to_le_bytes());
        header.extend_from_slice(&params.t_cost.to_le_bytes());
        header.extend_from_slice(&params.p_cost.to_le_bytes());
        header.extend_from_slice(&salt);
        header.extend_from_slice(&nonce_bytes);

        let aad = build_recovery_aad(&header);

        let sig_bytes = root.signing.to_secret_bytes();
        let kem_bytes = root.recovery_kem.to_secret_bytes();
        let mut plaintext = Zeroizing::new([0u8; RECOVERY_PLAINTEXT_LEN]);
        plaintext[..64].copy_from_slice(&*sig_bytes);
        plaintext[64..].copy_from_slice(&*kem_bytes);

        let cipher = XChaCha20Poly1305::new((&*key).into());
        let nonce = XNonce::from(nonce_bytes);
        let ciphertext = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?;

        let mut out = Vec::with_capacity(RECOVERY_HEADER_LEN + ciphertext.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Open and authenticate a sealed Recovery Kit produced by [`RecoveryKit::seal`]
    /// or [`RecoveryKit::seal_with_params`].
    pub fn open(bytes: &[u8], passphrase: &str) -> Result<UserRootIdentity, CryptoError> {
        if bytes.len() != RECOVERY_HEADER_LEN + RECOVERY_PLAINTEXT_LEN + RECOVERY_TAG_LEN {
            return Err(CryptoError::RecoveryDecryptFailed);
        }

        let (header, ciphertext) = bytes.split_at(RECOVERY_HEADER_LEN);
        if &header[0..4] != RECOVERY_KIT_MAGIC || header[4] != RECOVERY_KIT_VERSION {
            return Err(CryptoError::RecoveryDecryptFailed);
        }

        let m_cost_kib = u32::from_le_bytes(
            header[5..9]
                .try_into()
                .map_err(|_| CryptoError::RecoveryDecryptFailed)?,
        );
        let t_cost = u32::from_le_bytes(
            header[9..13]
                .try_into()
                .map_err(|_| CryptoError::RecoveryDecryptFailed)?,
        );
        let p_cost = u32::from_le_bytes(
            header[13..17]
                .try_into()
                .map_err(|_| CryptoError::RecoveryDecryptFailed)?,
        );
        let salt = &header[17..17 + RECOVERY_SALT_LEN];
        let nonce_bytes: [u8; RECOVERY_NONCE_LEN] = header
            [17 + RECOVERY_SALT_LEN..RECOVERY_HEADER_LEN]
            .try_into()
            .map_err(|_| CryptoError::RecoveryDecryptFailed)?;

        let params = Argon2Params {
            m_cost_kib,
            t_cost,
            p_cost,
        };
        let a2_params = params
            .to_argon2_params()
            .map_err(|_| CryptoError::RecoveryDecryptFailed)?;

        let key = derive_recovery_key(passphrase, salt, a2_params)
            .map_err(|_| CryptoError::RecoveryDecryptFailed)?;
        let aad = build_recovery_aad(header);

        let cipher = XChaCha20Poly1305::new((&*key).into());
        let nonce = XNonce::from(nonce_bytes);
        let plaintext = Zeroizing::new(
            cipher
                .decrypt(
                    &nonce,
                    Payload {
                        msg: ciphertext,
                        aad: &aad,
                    },
                )
                .map_err(|_| CryptoError::RecoveryDecryptFailed)?,
        );

        if plaintext.len() != RECOVERY_PLAINTEXT_LEN {
            return Err(CryptoError::RecoveryDecryptFailed);
        }

        let signing = HybridSigningKeypair::from_secret_bytes(&plaintext[..64])
            .map_err(|_| CryptoError::RecoveryDecryptFailed)?;
        let recovery_kem = HybridKemKeypair::from_secret_bytes(&plaintext[64..])
            .map_err(|_| CryptoError::RecoveryDecryptFailed)?;

        Ok(UserRootIdentity {
            signing,
            recovery_kem,
        })
    }
}

fn derive_recovery_key(
    passphrase: &str,
    salt: &[u8],
    params: Params,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut key = Zeroizing::new([0u8; 32]);
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    argon2
        .hash_password_into(passphrase.as_bytes(), salt, &mut *key)
        .map_err(|_| CryptoError::KdfError)?;
    Ok(key)
}

fn build_recovery_aad(header: &[u8]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(RECOVERY_KIT_AAD_PREFIX.len() + 1 + header.len());
    aad.extend_from_slice(RECOVERY_KIT_AAD_PREFIX);
    aad.push(0x00);
    aad.extend_from_slice(header);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid_kem::{HybridKemCiphertext, HybridKemKeypair, HybridKemPublicKey};
    use crate::hybrid_sig::{HybridSignature, HybridSigningKeypair, HybridVerifyingKey};
    use crate::CryptoError;
    use zeroize::Zeroize;

    #[test]
    fn hybrid_kem_roundtrip_and_tamper_rejection() {
        let kp = HybridKemKeypair::generate();
        let (mut ct, ss_sender) = kp.public_key().encapsulate(b"repo-wrap").unwrap();
        let ss_recv = kp.decapsulate(&ct, b"repo-wrap").unwrap();
        assert_eq!(ss_sender, ss_recv);
        assert_ne!(ss_sender, kp.decapsulate(&ct, b"wrong-context").unwrap());
        ct.mlkem_ct[0] ^= 0xFF;
        assert_ne!(ss_sender, kp.decapsulate(&ct, b"repo-wrap").unwrap());
    }

    #[test]
    fn hybrid_kem_rejects_malformed_and_low_order_inputs() {
        let kp = HybridKemKeypair::generate();

        let bad_pk_len = HybridKemPublicKey {
            x25519_pk: [1u8; 32],
            mlkem_ek: vec![0u8; 10],
        };
        assert_eq!(
            bad_pk_len.encapsulate(b"ctx"),
            Err(CryptoError::InvalidKeyLength)
        );

        let low_order_pk = HybridKemPublicKey {
            x25519_pk: [0u8; 32],
            mlkem_ek: kp.public_key().mlkem_ek.clone(),
        };
        assert_eq!(
            low_order_pk.encapsulate(b"ctx"),
            Err(CryptoError::KemFailure)
        );

        let bad_ct_len = HybridKemCiphertext {
            x25519_ephemeral_pk: [1u8; 32],
            mlkem_ct: vec![0u8; 5],
        };
        assert_eq!(
            kp.decapsulate(&bad_ct_len, b"ctx"),
            Err(CryptoError::InvalidKeyLength)
        );

        let (mut low_order_ct, _) = kp.public_key().encapsulate(b"ctx").unwrap();
        low_order_ct.x25519_ephemeral_pk = [0u8; 32];
        assert_eq!(
            kp.decapsulate(&low_order_ct, b"ctx"),
            Err(CryptoError::KemFailure)
        );
    }

    #[test]
    fn hybrid_kem_binds_transcript_against_x25519_high_bit_malleability() {
        let kp = HybridKemKeypair::generate();
        let (mut ct, ss_sender) = kp.public_key().encapsulate(b"repo-wrap").unwrap();
        assert_eq!(kp.decapsulate(&ct, b"repo-wrap").unwrap(), ss_sender);

        // RFC 7748 masks bit 255 of the u-coordinate; transcript binding must make it distinct.
        ct.x25519_ephemeral_pk[31] ^= 0x80;
        let ss_flipped_eph = kp.decapsulate(&ct, b"repo-wrap").unwrap();
        assert_ne!(ss_sender, ss_flipped_eph);

        // Flipping bit 255 on the recipient public key must also yield a distinct shared secret.
        let mut flipped_pk = kp.public_key().clone();
        flipped_pk.x25519_pk[31] ^= 0x80;
        let (ct_flipped_rcpt, ss_sender_flipped_rcpt) =
            flipped_pk.encapsulate(b"repo-wrap").unwrap();
        let ss_recv_flipped_rcpt = kp.decapsulate(&ct_flipped_rcpt, b"repo-wrap").unwrap();
        assert_ne!(ss_sender_flipped_rcpt, ss_recv_flipped_rcpt);
    }

    #[test]
    fn hybrid_signature_requires_both_ed25519_and_mldsa65() {
        let kp = HybridSigningKeypair::generate();
        let sig = kp.sign("netground-v1-test", b"hello pqc");
        assert!(kp
            .verifying_key()
            .verify("netground-v1-test", b"hello pqc", &sig)
            .is_ok());

        let mut bad_ed = sig.clone();
        bad_ed.ed25519_sig[0] ^= 0x01;
        assert!(matches!(
            kp.verifying_key()
                .verify("netground-v1-test", b"hello pqc", &bad_ed),
            Err(CryptoError::InvalidSignature)
        ));

        let mut bad_pqc = sig.clone();
        bad_pqc.mldsa_sig[0] ^= 0x01;
        assert!(matches!(
            kp.verifying_key()
                .verify("netground-v1-test", b"hello pqc", &bad_pqc),
            Err(CryptoError::InvalidSignature)
        ));
    }

    #[test]
    fn hybrid_signature_rejects_wrong_domain_and_malformed_bytes() {
        let kp = HybridSigningKeypair::generate();
        let sig = kp.sign("netground-v1-domain-a", b"payload");
        assert_eq!(
            kp.verifying_key()
                .verify("netground-v1-domain-b", b"payload", &sig),
            Err(CryptoError::InvalidSignature)
        );
        assert_eq!(
            kp.verifying_key()
                .verify("netground-v1-domain-a", b"tampered", &sig),
            Err(CryptoError::InvalidSignature)
        );

        let short_sig = HybridSignature {
            ed25519_sig: vec![0u8; 10],
            mldsa_sig: sig.mldsa_sig.clone(),
        };
        assert_eq!(
            kp.verifying_key()
                .verify("netground-v1-domain-a", b"payload", &short_sig),
            Err(CryptoError::InvalidSignature)
        );

        let bad_mldsa_sig = HybridSignature {
            ed25519_sig: sig.ed25519_sig.clone(),
            mldsa_sig: vec![0xFFu8; sig.mldsa_sig.len() - 1],
        };
        assert_eq!(
            kp.verifying_key()
                .verify("netground-v1-domain-a", b"payload", &bad_mldsa_sig),
            Err(CryptoError::InvalidSignature)
        );

        let bad_vk = HybridVerifyingKey {
            ed25519_vk: kp.verifying_key().ed25519_vk,
            mldsa_vk: vec![0u8; 12],
        };
        assert_eq!(
            bad_vk.verify("netground-v1-domain-a", b"payload", &sig),
            Err(CryptoError::InvalidKeyLength)
        );
    }

    #[test]
    fn safety_number_is_symmetric_and_recovery_kit_roundtrips() {
        let alice = UserRootIdentity::generate();
        let bob = UserRootIdentity::generate();
        let sn_ab = format_safety_number(&alice.public_bundle(), &bob.public_bundle());
        let sn_ba = format_safety_number(&bob.public_bundle(), &alice.public_bundle());
        assert_eq!(sn_ab, sn_ba);
        let groups: Vec<&str> = sn_ab.split(' ').collect();
        assert_eq!(groups.len(), 12);
        assert!(groups
            .iter()
            .all(|g| g.len() == 5 && g.bytes().all(|b| b.is_ascii_digit())));
        let sealed = RecoveryKit::seal(&alice, "correct-horse-battery-staple").unwrap();
        assert!(matches!(
            RecoveryKit::open(&sealed, "wrong-pass"),
            Err(CryptoError::RecoveryDecryptFailed)
        ));
        let restored = RecoveryKit::open(&sealed, "correct-horse-battery-staple").unwrap();
        assert_eq!(alice.pubkey_hash(), restored.pubkey_hash());

        // Ensure restored identity can still sign and decapsulate compatibly.
        let sig = restored.signing.sign("netground-v1-recovery-check", b"ok");
        assert!(alice
            .signing
            .verifying_key()
            .verify("netground-v1-recovery-check", b"ok", &sig)
            .is_ok());
        let (ct, ss) = alice
            .recovery_kem
            .public_key()
            .encapsulate(b"recovery-wrap")
            .unwrap();
        assert_eq!(
            restored
                .recovery_kem
                .decapsulate(&ct, b"recovery-wrap")
                .unwrap(),
            ss
        );
    }

    #[test]
    fn recovery_kit_rejects_tampered_and_oversized_headers() {
        let alice = UserRootIdentity::generate();
        let fast = Argon2Params {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        };
        let sealed = RecoveryKit::seal_with_params(&alice, "passphrase", &fast).unwrap();
        assert_eq!(
            RecoveryKit::open(&sealed, "passphrase")
                .unwrap()
                .pubkey_hash(),
            alice.pubkey_hash()
        );

        // Truncated
        assert_eq!(
            RecoveryKit::open(&sealed[..10], "passphrase").unwrap_err(),
            CryptoError::RecoveryDecryptFailed
        );

        // Tampered magic byte
        let mut bad_magic = sealed.clone();
        bad_magic[0] ^= 0x01;
        assert_eq!(
            RecoveryKit::open(&bad_magic, "passphrase").unwrap_err(),
            CryptoError::RecoveryDecryptFailed
        );

        // Tampered m_cost header (exceeding tightened 256 MiB DoS cap)
        let mut huge_mem = sealed.clone();
        huge_mem[5..9].copy_from_slice(&(MAX_RECOVERY_M_COST_KIB + 1).to_le_bytes());
        assert_eq!(
            RecoveryKit::open(&huge_mem, "passphrase").unwrap_err(),
            CryptoError::RecoveryDecryptFailed
        );

        // Tampered t_cost header (exceeding tightened cap)
        let mut huge_t = sealed.clone();
        huge_t[9..13].copy_from_slice(&(MAX_RECOVERY_T_COST + 1).to_le_bytes());
        assert_eq!(
            RecoveryKit::open(&huge_t, "passphrase").unwrap_err(),
            CryptoError::RecoveryDecryptFailed
        );

        // Tampered p_cost header (exceeding tightened cap)
        let mut huge_p = sealed.clone();
        huge_p[13..17].copy_from_slice(&(MAX_RECOVERY_P_COST + 1).to_le_bytes());
        assert_eq!(
            RecoveryKit::open(&huge_p, "passphrase").unwrap_err(),
            CryptoError::RecoveryDecryptFailed
        );

        // Trailing byte rejected before running Argon2id
        let mut with_trailing = sealed.clone();
        with_trailing.push(0x00);
        assert_eq!(
            RecoveryKit::open(&with_trailing, "passphrase").unwrap_err(),
            CryptoError::RecoveryDecryptFailed
        );

        // Tampered m_cost header (within caps — caught by header AAD binding)
        let mut changed_mem = sealed.clone();
        changed_mem[5..9].copy_from_slice(&128u32.to_le_bytes());
        assert_eq!(
            RecoveryKit::open(&changed_mem, "passphrase").unwrap_err(),
            CryptoError::RecoveryDecryptFailed
        );

        // Tampered ciphertext byte
        let mut bad_body = sealed.clone();
        let last = bad_body.len() - 1;
        bad_body[last] ^= 0x40;
        assert_eq!(
            RecoveryKit::open(&bad_body, "passphrase").unwrap_err(),
            CryptoError::RecoveryDecryptFailed
        );

        // Production default enforces >= 64 MiB and t_cost >= 3
        let prod = Argon2Params::production();
        assert!(prod.m_cost_kib >= 65_536);
        assert!(prod.t_cost >= 3);
        assert!(prod.p_cost >= 1);

        // Invalid custom params rejected (below floor and above DoS caps)
        for bad in [
            Argon2Params {
                m_cost_kib: 4,
                t_cost: 1,
                p_cost: 1,
            },
            Argon2Params {
                m_cost_kib: 64,
                t_cost: 0,
                p_cost: 1,
            },
            Argon2Params {
                m_cost_kib: 64,
                t_cost: 1,
                p_cost: 0,
            },
            Argon2Params {
                m_cost_kib: MAX_RECOVERY_M_COST_KIB + 1,
                t_cost: 1,
                p_cost: 1,
            },
            Argon2Params {
                m_cost_kib: 64,
                t_cost: MAX_RECOVERY_T_COST + 1,
                p_cost: 1,
            },
            Argon2Params {
                m_cost_kib: 64,
                t_cost: 1,
                p_cost: MAX_RECOVERY_P_COST + 1,
            },
        ] {
            assert_eq!(
                RecoveryKit::seal_with_params(&alice, "passphrase", &bad),
                Err(CryptoError::KdfError)
            );
        }
    }

    #[test]
    fn device_identity_and_public_bundles_serde_roundtrip() {
        let user = UserRootIdentity::generate();
        let device = DeviceIdentity::generate();
        let (ct, _) = device.kem.public_key().encapsulate(b"bundle-test").unwrap();
        let sig = device.signing.sign("bundle-test", b"msg");

        let user_bundle = user.public_bundle();
        let device_bundle = device.public_bundle();

        let u_bytes = postcard::to_stdvec(&user_bundle).unwrap();
        let u_dec: UserPublicBundle = postcard::from_bytes(&u_bytes).unwrap();
        assert_eq!(u_dec, user_bundle);

        let d_bytes = postcard::to_stdvec(&device_bundle).unwrap();
        let d_dec: DevicePublicBundle = postcard::from_bytes(&d_bytes).unwrap();
        assert_eq!(d_dec, device_bundle);

        let ct_bytes = postcard::to_stdvec(&ct).unwrap();
        let ct_dec: HybridKemCiphertext = postcard::from_bytes(&ct_bytes).unwrap();
        assert_eq!(ct_dec, ct);

        let sig_bytes = postcard::to_stdvec(&sig).unwrap();
        let sig_dec: HybridSignature = postcard::from_bytes(&sig_bytes).unwrap();
        assert_eq!(sig_dec, sig);

        assert_eq!(d_dec.device_id, device.device_id);
        assert_eq!(user_bundle.pubkey_hash(), user.pubkey_hash());
    }

    #[test]
    fn zeroize_clears_secret_key_material() {
        let mut user = UserRootIdentity::generate();
        user.zeroize();
        assert_eq!(*user.signing.to_secret_bytes(), [0u8; 64]);
        assert_eq!(*user.recovery_kem.to_secret_bytes(), [0u8; 96]);

        let mut device = DeviceIdentity::generate();
        device.zeroize();
        assert_eq!(*device.signing.to_secret_bytes(), [0u8; 64]);
        assert_eq!(*device.kem.to_secret_bytes(), [0u8; 96]);
    }

    #[test]
    fn identity_secret_bytes_roundtrip_and_reject_bad_lengths() {
        let root = UserRootIdentity::generate();
        let root_raw = root.to_secret_bytes();
        let root_restored = UserRootIdentity::from_secret_bytes(root_raw.as_slice()).unwrap();
        assert_eq!(root_restored.pubkey_hash(), root.pubkey_hash());
        assert_eq!(
            UserRootIdentity::from_secret_bytes(&root_raw[..10]).unwrap_err(),
            CryptoError::InvalidKeyLength
        );

        let dev = DeviceIdentity::generate();
        let dev_raw = dev.to_secret_bytes();
        let dev_restored = DeviceIdentity::from_secret_bytes(dev_raw.as_slice()).unwrap();
        assert_eq!(dev_restored.device_id, dev.device_id);
        assert_eq!(dev_restored.public_bundle(), dev.public_bundle());
        assert_eq!(
            DeviceIdentity::from_secret_bytes(&dev_raw[..10]).unwrap_err(),
            CryptoError::InvalidKeyLength
        );
    }
}
