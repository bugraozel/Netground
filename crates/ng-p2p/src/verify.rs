//! Verification uses only the public membership chain. No epoch secrets are required.
use crate::protocol::*;
use crate::{P2pError, P2pResult};
use ng_crypto::{
    AadContext, EpochBundle, HybridSigningKeypair, HybridVerifyingKey, ObjectType, PROTOCOL_VERSION,
};
use ng_vcs::EncryptedBlobChunk;
use std::collections::HashSet;
use uuid::Uuid;

const BLOB_DOMAIN: &str = "netground-v1-p2p-blob-batch";

fn require(ok: bool, reason: &str) -> P2pResult<()> {
    if !ok {
        return Err(P2pError::Invalid(reason.into()));
    }
    Ok(())
}

pub fn verify_epoch(epoch: &EpochBundle, previous: Option<&EpochBundle>) -> P2pResult<()> {
    ng_crypto::verify_epoch_bundle(epoch, previous)?;
    // Existing manifest signatures bind the author, but not device_id.
    // A signing key must identify exactly one device for that author.
    for member in &epoch.members {
        let mut ids = HashSet::new();
        let mut keys = HashSet::new();
        for dev in &member.devices {
            require(
                ids.insert(dev.device_id) && keys.insert(dev.signing_vk.ed25519_vk),
                "ambiguous device identity",
            )?;
            dev.signing_vk.validate()?;
        }
    }
    Ok(())
}

/// The epoch argument must come from an already verified, locally pinned chain.
pub fn writer_key(epoch: &EpochBundle, stream: StreamId) -> P2pResult<&HybridVerifyingKey> {
    epoch
        .members
        .iter()
        .find(|m| m.user_pubkey_hash == stream.author_pubkey_hash && m.role.can_write())
        .and_then(|m| m.devices.iter().find(|d| d.device_id == stream.device_id))
        .map(|d| &d.signing_vk)
        .ok_or(P2pError::Denied)
}

fn binding(epoch: &EpochBundle, repo_id: Uuid, number: u64) -> P2pResult<()> {
    require(
        epoch.repo_id == repo_id && epoch.epoch == number,
        "repository or epoch mismatch",
    )
}

fn context(repo_id: Uuid, epoch: u64, object_type: ObjectType) -> AadContext {
    AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id,
        epoch,
        object_type,
    }
}

fn chain_shape(seq: u64, previous: Option<Hash>) -> P2pResult<()> {
    require(
        seq > 0 && (seq == 1) == previous.is_none(),
        "invalid initial sequence or predecessor",
    )
}

pub fn verify_manifest(item: &P2pManifestEnvelope, epoch: &EpochBundle) -> P2pResult<()> {
    let m = &item.manifest;
    binding(epoch, m.repo_id, m.epoch)?;
    chain_shape(m.seq, m.prev_state_hash)?;
    require(
        m.encrypted_payload.aad == context(m.repo_id, m.epoch, ObjectType::RepoManifest),
        "manifest AAD mismatch",
    )?;
    ng_vcs::verify_manifest_signature(m, writer_key(epoch, item.stream())?)?;
    Ok(())
}

pub fn verify_social(item: &P2pSocialEnvelope, epoch: &EpochBundle) -> P2pResult<()> {
    let e = &item.event;
    binding(epoch, e.repo_id, e.epoch)?;
    chain_shape(e.seq, e.prev_event_hash)?;
    require(e.has_valid_aad(), "social AAD mismatch")?;
    require(
        epoch
            .member_role(&e.author_pubkey_hash)
            .is_some_and(|role| {
                ng_social::role_allows_event(role, e.encrypted_payload.aad.object_type)
            }),
        "social event author lacks the required role",
    )?;
    ng_social::verify_event_signature(e, writer_key(epoch, item.stream())?)?;
    Ok(())
}

fn batch_message(
    repo_id: Uuid,
    epoch: u64,
    stream: StreamId,
    chunks: &[EncryptedBlobChunk],
) -> P2pResult<Vec<u8>> {
    require(
        (1..=MAX_BLOBS_PER_PAGE).contains(&chunks.len()),
        "invalid page size",
    )?;
    let mut descriptors = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        require(
            chunk.epoch == epoch
                && chunk.envelope.aad.protocol_version == PROTOCOL_VERSION
                && chunk.envelope.aad.repo_id == repo_id
                && chunk.envelope.aad.epoch == epoch
                && matches!(
                    chunk.envelope.aad.object_type,
                    ObjectType::BlobChunk | ObjectType::AttachmentBlob | ObjectType::ProfileAvatar
                ),
            "chunk binding mismatch",
        )?;
        require(
            (16..=ng_vcs::MAX_CHUNK_BYTES + 16).contains(&chunk.envelope.ciphertext.len()),
            "invalid chunk size",
        )?;
        let envelope = postcard::to_stdvec(&chunk.envelope)?;
        require(
            envelope.len() <= MAX_CHUNK_ENVELOPE_BYTES,
            "oversized envelope",
        )?;
        descriptors.push((
            chunk.blob_id,
            *blake3::hash(&envelope).as_bytes(),
            envelope.len() as u64,
        ));
    }
    Ok(postcard::to_stdvec(&(repo_id, epoch, stream, descriptors))?)
}

impl SignedBlobBatch {
    pub fn sign(
        repo_id: Uuid,
        stream: StreamId,
        chunks: Vec<EncryptedBlobChunk>,
        key: &HybridSigningKeypair,
    ) -> P2pResult<Self> {
        let epoch = chunks
            .first()
            .ok_or_else(|| P2pError::Invalid("empty blob batch".into()))?
            .epoch;
        let message = batch_message(repo_id, epoch, stream, &chunks)?;
        Ok(Self {
            repo_id,
            epoch,
            stream,
            chunks,
            signature: key.sign(BLOB_DOMAIN, &message),
        })
    }

    pub fn sign_pages(
        repo_id: Uuid,
        stream: StreamId,
        chunks: &[EncryptedBlobChunk],
        key: &HybridSigningKeypair,
    ) -> P2pResult<Vec<Self>> {
        chunks
            .chunks(MAX_BLOBS_PER_PAGE)
            .map(|page| Self::sign(repo_id, stream, page.to_vec(), key))
            .collect()
    }
}

pub fn verify_blobs(batch: &SignedBlobBatch, epoch: &EpochBundle) -> P2pResult<()> {
    binding(epoch, batch.repo_id, batch.epoch)?;
    let key = writer_key(epoch, batch.stream)?;
    let message = batch_message(batch.repo_id, batch.epoch, batch.stream, &batch.chunks)?;
    key.verify(BLOB_DOMAIN, &message, &batch.signature)?;
    Ok(())
}

/// Check both sides against the already authenticated local membership history.
/// A self-signed alternative root from an unrelated key cannot freeze a repo.
pub fn verify_proof(proof: &EquivocationProof, chain: &[EpochBundle]) -> P2pResult<()> {
    let at = |n: u64| {
        chain
            .iter()
            .find(|e| e.epoch == n && e.repo_id == proof.repo_id())
            .ok_or(P2pError::NotFound)
    };
    match proof {
        EquivocationProof::EpochConflict(a, b) => {
            require(
                a.repo_id == b.repo_id && a.epoch == b.epoch && a != b,
                "not an epoch conflict",
            )?;
            let previous = match a.epoch.checked_sub(1) {
                Some(n) => Some(at(n)?),
                None => {
                    let root = at(0)?;
                    require(
                        (a == root || b == root) && a.author_pubkey_hash == b.author_pubkey_hash,
                        "unrelated epoch roots",
                    )?;
                    None
                }
            };
            verify_epoch(a, previous)?;
            verify_epoch(b, previous)
        }
        EquivocationProof::ManifestConflict(a, b) => {
            require(
                a.stream() == b.stream() && a.manifest.seq == b.manifest.seq && a != b,
                "not a manifest conflict",
            )?;
            verify_manifest(a, at(a.manifest.epoch)?)?;
            verify_manifest(b, at(b.manifest.epoch)?)
        }
        EquivocationProof::SocialConflict(a, b) => {
            require(
                a.stream() == b.stream() && a.event.seq == b.event.seq && a != b,
                "not a social conflict",
            )?;
            verify_social(a, at(a.event.epoch)?)?;
            verify_social(b, at(b.event.epoch)?)
        }
    }
}
