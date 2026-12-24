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
    let mut out = Vec::new();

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

        out.extend_from_slice(&plaintext);
    }

    Ok(out)
}
