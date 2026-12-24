//! Bounded chunking, keyed deduplication, and XChaCha20-Poly1305 encryption for object bundles.

use std::collections::{HashMap, HashSet};

use ng_crypto::{
    open_envelope, seal_envelope, AadContext, EncryptedEnvelope, ObjectType, VcsEpochKey,
    PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{hex_encode, VcsError};

/// Maximum plaintext byte size of a single encrypted repository chunk (1 MiB).
pub const MAX_CHUNK_BYTES: usize = 1024 * 1024;

/// Maximum expanded plaintext byte size permitted when joining a pack (256 MiB).
pub const MAX_PACK_EXPANDED_BYTES: usize = 256 * 1024 * 1024;

/// A single encrypted, keyed-deduplicated repository object chunk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBlobChunk {
    pub blob_id: [u8; 32],
    pub epoch: u64,
    pub envelope: EncryptedEnvelope,
}

/// Split `raw_pack` into `<= MAX_CHUNK_BYTES` slices, compute each keyed `blob_id`,
/// and encrypt unique chunks under `key.blob_enc_key()` with `ObjectType::BlobChunk` AAD.
///
/// Returns `(ordered_ids, unique_chunks)` where `ordered_ids` preserves exact chunk order
/// and multiplicity for reconstruction.
pub fn split_and_encrypt_pack(
    repo_id: Uuid,
    key: &VcsEpochKey,
    raw_pack: &[u8],
) -> Result<(Vec<[u8; 32]>, Vec<EncryptedBlobChunk>), VcsError> {
    if raw_pack.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }

    let enc_key = Zeroizing::new(key.blob_enc_key());
    let aad = AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id,
        epoch: key.epoch,
        object_type: ObjectType::BlobChunk,
    };

    let estimated = raw_pack.len().div_ceil(MAX_CHUNK_BYTES);
    let mut ordered_ids = Vec::with_capacity(estimated);
    let mut chunks = Vec::with_capacity(estimated);
    let mut seen = HashSet::with_capacity(estimated);

    for slice in raw_pack.chunks(MAX_CHUNK_BYTES) {
        let blob_id = key.compute_blob_id(slice);
        ordered_ids.push(blob_id);

        if seen.insert(blob_id) {
            let envelope = seal_envelope(&enc_key, aad, slice)?;
            chunks.push(EncryptedBlobChunk {
                blob_id,
                epoch: key.epoch,
                envelope,
            });
        }
    }

    Ok((ordered_ids, chunks))
}

/// Reconstruct a raw object bundle from `ordered_ids` and `chunks`, verifying epoch key
/// matching, `ObjectType::BlobChunk` AEAD authentication, and keyed `blob_id` integrity.
pub fn decrypt_and_join_pack(
    repo_id: Uuid,
    keys: &HashMap<u64, VcsEpochKey>,
    ordered_ids: &[[u8; 32]],
    chunks: &HashMap<[u8; 32], EncryptedBlobChunk>,
) -> Result<Vec<u8>, VcsError> {
    decrypt_and_join_pack_with_limit(repo_id, keys, ordered_ids, chunks, MAX_PACK_EXPANDED_BYTES)
}

fn decrypt_and_join_pack_with_limit(
    repo_id: Uuid,
    keys: &HashMap<u64, VcsEpochKey>,
    ordered_ids: &[[u8; 32]],
    chunks: &HashMap<[u8; 32], EncryptedBlobChunk>,
    max_expanded_bytes: usize,
) -> Result<Vec<u8>, VcsError> {
    let mut out = Zeroizing::new(Vec::new());

    for blob_id in ordered_ids {
        let chunk = chunks
            .get(blob_id)
            .ok_or_else(|| VcsError::MissingChunk(hex_encode(blob_id)))?;

        if chunk.blob_id != *blob_id {
            return Err(VcsError::ChunkIntegrityMismatch {
                expected: hex_encode(blob_id),
                actual: hex_encode(&chunk.blob_id),
            });
        }

        let key = keys
            .get(&chunk.epoch)
            .ok_or(VcsError::MissingEpochKey(chunk.epoch))?;

        if key.epoch != chunk.epoch {
            return Err(VcsError::ChunkEpochMismatch {
                expected: chunk.epoch,
                actual: key.epoch,
            });
        }

        let expected_aad = AadContext {
            protocol_version: PROTOCOL_VERSION,
            repo_id,
            epoch: chunk.epoch,
            object_type: ObjectType::BlobChunk,
        };
        let enc_key = Zeroizing::new(key.blob_enc_key());
        let plaintext = Zeroizing::new(open_envelope(&enc_key, &expected_aad, &chunk.envelope)?);

        let actual_blob_id = key.compute_blob_id(&plaintext);
        if actual_blob_id != *blob_id {
            return Err(VcsError::ChunkIntegrityMismatch {
                expected: hex_encode(blob_id),
                actual: hex_encode(&actual_blob_id),
            });
        }

        let new_len = out.len().checked_add(plaintext.len());
        if new_len.is_none_or(|n| n > max_expanded_bytes) {
            return Err(VcsError::InvalidBundle(format!(
                "expanded pack exceeds maximum permitted size of {max_expanded_bytes} bytes"
            )));
        }

        out.extend_from_slice(&plaintext);
    }

    Ok(std::mem::take(&mut *out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decrypt_and_join_pack_rejects_amplification_beyond_cap() {
        assert_eq!(MAX_PACK_EXPANDED_BYTES, 256 * 1024 * 1024);

        let repo_id = Uuid::new_v4();
        let key = VcsEpochKey::generate(0);
        let one_mib = vec![0xABu8; MAX_CHUNK_BYTES];
        let (ids, chunks) = split_and_encrypt_pack(repo_id, &key, &one_mib).unwrap();
        let blob_id = ids[0];
        let chunk_map: HashMap<[u8; 32], EncryptedBlobChunk> =
            chunks.into_iter().map(|c| (c.blob_id, c)).collect();
        let keys = HashMap::from([(key.epoch, key)]);

        let limit = 2 * MAX_CHUNK_BYTES;
        let ok_ids = vec![blob_id; 2];
        assert_eq!(
            decrypt_and_join_pack_with_limit(repo_id, &keys, &ok_ids, &chunk_map, limit)
                .unwrap()
                .len(),
            limit
        );

        let amplified_ids = vec![blob_id; 3];
        let err =
            decrypt_and_join_pack_with_limit(repo_id, &keys, &amplified_ids, &chunk_map, limit)
                .unwrap_err();
        assert!(
            matches!(err, VcsError::InvalidBundle(_)),
            "expected InvalidBundle for pack amplification, got {err:?}"
        );
    }
}
