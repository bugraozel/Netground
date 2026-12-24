//! Encrypted, hybrid-PQC-signed repository manifests and hash-chained state roots.

use std::collections::{BTreeMap, HashMap};

use ng_crypto::{
    open_envelope, seal_envelope, AadContext, EncryptedEnvelope, HybridSignature,
    HybridSigningKeypair, HybridVerifyingKey, ObjectType, VcsEpochKey, PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{hex_encode, VcsError};

/// Hybrid signature domain separator for repository manifests.
pub const MANIFEST_SIG_DOMAIN: &str = "netground-v1-manifest";

const MANIFEST_STATE_HASH_DOMAIN: &[u8] = b"netground-v1-manifest-state\0";

/// Ordered reference to the encrypted chunks comprising one packed object bundle.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackRecord {
    pub pack_id: [u8; 32],
    pub epoch: u64,
    pub chunk_ids: Vec<[u8; 32]>,
}

/// Encrypted repository metadata payload stored inside a [`SignedManifest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestPayload {
    pub repo_name: String,
    pub refs: BTreeMap<String, String>,
    pub pack_manifest: Vec<PackRecord>,
}

/// Hash-chained, hybrid-signed repository manifest with an encrypted [`ManifestPayload`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedManifest {
    pub repo_id: Uuid,
    pub epoch: u64,
    pub seq: u64,
    pub prev_state_hash: Option<[u8; 32]>,
    pub encrypted_payload: EncryptedEnvelope,
    pub author_pubkey_hash: [u8; 32],
    pub signature: HybridSignature,
}

impl SignedManifest {
    /// Compute the canonical BLAKE3 state hash committing to all manifest fields and signature.
    pub fn state_hash(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(MANIFEST_STATE_HASH_DOMAIN);
        let signing_bytes = canonical_signing_bytes(
            self.repo_id,
            self.epoch,
            self.seq,
            self.prev_state_hash,
            &self.encrypted_payload,
            &self.author_pubkey_hash,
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

    /// Return the short 16-character lowercase hex fingerprint for out-of-band comparison.
    pub fn state_root_fingerprint(&self) -> String {
        hex_encode(&self.state_hash()[..8])
    }
}

/// Encrypt `payload` under `key.manifest_enc_key()` and sign the manifest envelope with `signer`.
pub fn create_signed_manifest(
    repo_id: Uuid,
    key: &VcsEpochKey,
    seq: u64,
    prev_state_hash: Option<[u8; 32]>,
    payload: &ManifestPayload,
    signer: &HybridSigningKeypair,
    author_pubkey_hash: [u8; 32],
) -> Result<SignedManifest, VcsError> {
    let plaintext = Zeroizing::new(
        postcard::to_stdvec(payload).map_err(|e| VcsError::Serialization(e.to_string()))?,
    );
    let aad = AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id,
        epoch: key.epoch,
        object_type: ObjectType::RepoManifest,
    };
    let enc_key = Zeroizing::new(key.manifest_enc_key());
    let encrypted_payload = seal_envelope(&enc_key, aad, &plaintext)?;

    let msg = canonical_signing_bytes(
        repo_id,
        key.epoch,
        seq,
        prev_state_hash,
        &encrypted_payload,
        &author_pubkey_hash,
    );
    let signature = signer.sign(MANIFEST_SIG_DOMAIN, &msg);

    Ok(SignedManifest {
        repo_id,
        epoch: key.epoch,
        seq,
        prev_state_hash,
        encrypted_payload,
        author_pubkey_hash,
        signature,
    })
}

/// Verify the hybrid Ed25519 + ML-DSA-65 signature over `manifest`'s canonical signing bytes.
pub fn verify_manifest_signature(
    manifest: &SignedManifest,
    verifier: &HybridVerifyingKey,
) -> Result<(), VcsError> {
    let msg = canonical_signing_bytes(
        manifest.repo_id,
        manifest.epoch,
        manifest.seq,
        manifest.prev_state_hash,
        &manifest.encrypted_payload,
        &manifest.author_pubkey_hash,
    );
    verifier.verify(MANIFEST_SIG_DOMAIN, &msg, &manifest.signature)?;
    Ok(())
}

/// Verify the hybrid signature on `manifest`, then authenticate and decrypt its payload.
pub fn verify_and_decrypt_manifest(
    manifest: &SignedManifest,
    keys: &HashMap<u64, VcsEpochKey>,
    verifier: &HybridVerifyingKey,
) -> Result<ManifestPayload, VcsError> {
    verify_manifest_signature(manifest, verifier)?;

    let key = keys
        .get(&manifest.epoch)
        .ok_or(VcsError::MissingEpochKey(manifest.epoch))?;
    if key.epoch != manifest.epoch {
        return Err(VcsError::ManifestEpochMismatch {
            expected: manifest.epoch,
            actual: key.epoch,
        });
    }

    let expected_aad = AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id: manifest.repo_id,
        epoch: manifest.epoch,
        object_type: ObjectType::RepoManifest,
    };
    let enc_key = Zeroizing::new(key.manifest_enc_key());
    let plaintext = Zeroizing::new(open_envelope(
        &enc_key,
        &expected_aad,
        &manifest.encrypted_payload,
    )?);
    postcard::from_bytes::<ManifestPayload>(&plaintext)
        .map_err(|e| VcsError::Serialization(e.to_string()))
}

fn canonical_signing_bytes(
    repo_id: Uuid,
    epoch: u64,
    seq: u64,
    prev_state_hash: Option<[u8; 32]>,
    encrypted_payload: &EncryptedEnvelope,
    author_pubkey_hash: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        2 + 16 + 8 + 8 + 33 + 27 + 24 + 32 + 8 + encrypted_payload.ciphertext.len() + 32,
    );
    out.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
    out.extend_from_slice(repo_id.as_bytes());
    out.extend_from_slice(&epoch.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    match prev_state_hash {
        None => out.push(0),
        Some(prev) => {
            out.push(1);
            out.extend_from_slice(&prev);
        }
    }
    out.extend_from_slice(&encrypted_payload.aad.to_bytes());
    out.extend_from_slice(&encrypted_payload.nonce);
    out.extend_from_slice(&encrypted_payload.key_commitment);
    out.extend_from_slice(&(encrypted_payload.ciphertext.len() as u64).to_be_bytes());
    out.extend_from_slice(&encrypted_payload.ciphertext);
    out.extend_from_slice(author_pubkey_hash);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use ng_crypto::CryptoError;

    #[test]
    fn resigned_cross_repo_manifest_payload_is_rejected_by_aead() {
        let repo_a = Uuid::new_v4();
        let repo_b = Uuid::new_v4();
        let key = VcsEpochKey::generate(0);
        let signer = HybridSigningKeypair::generate();
        let author_hash = [0x55; 32];
        let payload = ManifestPayload {
            repo_name: "repo-a".into(),
            refs: BTreeMap::new(),
            pack_manifest: Vec::new(),
        };

        let m_a =
            create_signed_manifest(repo_a, &key, 0, None, &payload, &signer, author_hash).unwrap();
        let msg = canonical_signing_bytes(
            repo_b,
            m_a.epoch,
            m_a.seq,
            m_a.prev_state_hash,
            &m_a.encrypted_payload,
            &author_hash,
        );
        let forged = SignedManifest {
            repo_id: repo_b,
            epoch: m_a.epoch,
            seq: m_a.seq,
            prev_state_hash: m_a.prev_state_hash,
            encrypted_payload: m_a.encrypted_payload,
            author_pubkey_hash: author_hash,
            signature: signer.sign(MANIFEST_SIG_DOMAIN, &msg),
        };

        let keys = HashMap::from([(key.epoch, key)]);
        let err = verify_and_decrypt_manifest(&forged, &keys, signer.verifying_key()).unwrap_err();
        assert!(matches!(
            err,
            VcsError::Crypto(CryptoError::AuthenticationFailed)
        ));
    }
}
