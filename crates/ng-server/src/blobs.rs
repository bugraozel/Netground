//! Content-addressed encrypted blob file storage partitioned strictly by repository ID.

use std::path::PathBuf;

use ng_vcs::{EncryptedBlobChunk, MAX_CHUNK_BYTES};
use tokio::io::AsyncWriteExt;
use uuid::Uuid;

use crate::{hex_encode, ApiError};

const MAX_STORED_CHUNK_FILE_BYTES: u64 = (MAX_CHUNK_BYTES + 2048) as u64;

/// Filesystem store holding opaque `postcard`-encoded [`EncryptedBlobChunk`] files.
#[derive(Clone, Debug)]
pub struct BlobStore {
    root_dir: PathBuf,
}

impl BlobStore {
    /// Create a new blob store rooted at `root_dir`.
    pub fn new(root_dir: PathBuf) -> Self {
        Self { root_dir }
    }

    /// Persist `chunk` immutably under `<root_dir>/<repo_hex>/<blob_hex>.ngblob`.
    ///
    /// Returns `(relative_path, encoded_byte_len)`. Re-uploading an already present chunk is
    /// an idempotent no-op that preserves the existing file on disk.
    pub async fn put_chunk(
        &self,
        repo_id: Uuid,
        chunk: &EncryptedBlobChunk,
    ) -> Result<(String, u64), ApiError> {
        let rel_path = expected_rel_path(repo_id, &chunk.blob_id);
        let full_path = self.root_dir.join(&rel_path);
        let encoded = postcard::to_stdvec(chunk)
            .map_err(|e| ApiError::Internal(format!("failed to encode blob chunk: {e}")))?;
        let encoded_len = encoded.len() as u64;

        if tokio::fs::try_exists(&full_path).await.map_err(io_err)? {
            return Ok((rel_path, encoded_len));
        }

        if let Some(parent) = full_path.parent() {
            tokio::fs::create_dir_all(parent).await.map_err(io_err)?;
        }

        let tmp_name = format!(
            "{}.{}.tmp",
            hex_encode(&chunk.blob_id),
            Uuid::new_v4().simple()
        );
        let tmp_path = full_path
            .parent()
            .expect("blob path always has repo parent dir")
            .join(tmp_name);

        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .await
            .map_err(io_err)?;
        if let Err(err) = file.write_all(&encoded).await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(io_err(err));
        }
        if let Err(err) = file.flush().await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(io_err(err));
        }
        if let Err(err) = file.sync_all().await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(io_err(err));
        }
        drop(file);

        // Publish atomically and immutably across Unix and Windows without overwriting existing blobs.
        match tokio::fs::hard_link(&tmp_path, &full_path).await {
            Ok(()) => {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                Ok((rel_path, encoded_len))
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                Ok((rel_path, encoded_len))
            }
            Err(err) => {
                let _ = tokio::fs::remove_file(&tmp_path).await;
                Err(io_err(err))
            }
        }
    }

    /// Read and decode an [`EncryptedBlobChunk`], rejecting any relative path mismatch.
    pub async fn get_chunk(
        &self,
        repo_id: Uuid,
        blob_id: &[u8; 32],
        db_rel_path: &str,
    ) -> Result<EncryptedBlobChunk, ApiError> {
        let expected = expected_rel_path(repo_id, blob_id);
        if db_rel_path != expected {
            return Err(ApiError::Internal(
                "blob path mismatch against expected canonical key".into(),
            ));
        }
        let full_path = self.root_dir.join(&expected);
        let meta = tokio::fs::metadata(&full_path).await.map_err(io_err)?;
        if meta.len() > MAX_STORED_CHUNK_FILE_BYTES {
            return Err(ApiError::Internal(
                "stored blob chunk exceeds maximum permitted size".into(),
            ));
        }
        let bytes = tokio::fs::read(&full_path).await.map_err(io_err)?;
        let chunk: EncryptedBlobChunk = postcard::from_bytes(&bytes)
            .map_err(|e| ApiError::Internal(format!("corrupt stored blob chunk: {e}")))?;
        if chunk.blob_id != *blob_id {
            return Err(ApiError::Internal("stored blob_id mismatch".into()));
        }
        Ok(chunk)
    }
}

fn expected_rel_path(repo_id: Uuid, blob_id: &[u8; 32]) -> String {
    format!("{}/{}.ngblob", repo_id.simple(), hex_encode(blob_id))
}

fn io_err(err: std::io::Error) -> ApiError {
    ApiError::Internal(format!("blob storage io error: {err}"))
}

#[cfg(test)]
mod tests {
    use ng_crypto::VcsEpochKey;
    use ng_vcs::split_and_encrypt_pack;
    use tempfile::TempDir;

    use super::*;

    #[tokio::test]
    async fn blob_store_rejects_path_traversal_and_preserves_existing_chunk() {
        let tmp = TempDir::new().unwrap();
        let store = BlobStore::new(tmp.path().to_path_buf());
        let repo_id = Uuid::new_v4();
        let key = VcsEpochKey::generate(0);
        let (_, chunks) = split_and_encrypt_pack(repo_id, &key, b"immutable-chunk").unwrap();
        let chunk = &chunks[0];

        let (rel, size) = store.put_chunk(repo_id, chunk).await.unwrap();
        assert!(size > 0);
        let loaded = store
            .get_chunk(repo_id, &chunk.blob_id, &rel)
            .await
            .unwrap();
        assert_eq!(loaded, *chunk);

        // Tampered relative path in DB metadata must be rejected.
        let err = store
            .get_chunk(repo_id, &chunk.blob_id, "../escape.ngblob")
            .await
            .unwrap_err();
        assert!(matches!(err, ApiError::Internal(_)));

        // Re-putting the same blob_id must not overwrite the existing immutable file.
        let mut tampered = chunk.clone();
        tampered.envelope.ciphertext[0] ^= 0xFF;
        store.put_chunk(repo_id, &tampered).await.unwrap();
        let still_original = store
            .get_chunk(repo_id, &chunk.blob_id, &rel)
            .await
            .unwrap();
        assert_eq!(still_original, *chunk);
    }
}
