//! Chunked, CMT-4 AEAD-encrypted chat attachments with magic-byte MIME sniffing
//! and strict filename validation.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::envelope::{open_envelope, seal_envelope, AadContext, EncryptedEnvelope, ObjectType};
use crate::epoch::SocialEpochKey;
use crate::private_channel::ChannelEpochKey;
use crate::{CryptoError, PROTOCOL_VERSION};

/// Maximum plaintext attachment size (16 MiB).
pub const MAX_ATTACHMENT_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum plaintext bytes per encrypted attachment chunk (1 MiB).
pub const MAX_ATTACHMENT_CHUNK_BYTES: usize = 1024 * 1024;
/// Maximum attachments allowed on a single chat message.
pub const MAX_ATTACHMENTS_PER_MESSAGE: usize = 4;
/// Maximum character length of a sanitized attachment filename.
pub const MAX_ATTACHMENT_NAME_CHARS: usize = 128;
/// Maximum plaintext bytes allowed for inline raster preview (8 MiB).
pub const MAX_INLINE_PREVIEW_BYTES: u64 = 8 * 1024 * 1024;

const SOCIAL_ATT_CHUNK_LABEL: &[u8] = b"netground-v1-social-att-chunk\0";
const PRIVATE_ATT_CHUNK_LABEL: &[u8] = b"netground-v1-priv-att-chunk\0";
const ATT_BLOB_ID_LABEL: &[u8] = b"netground-v1-att-blob-id\0";

/// Verified MIME categories derived strictly from magic bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowedMime {
    ImagePng,
    ImageJpeg,
    ImageWebp,
    TextPlain,
    ApplicationPdf,
    ApplicationOctetStream,
}

impl AllowedMime {
    /// Canonical MIME string for display or `data:` raster previews.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ImagePng => "image/png",
            Self::ImageJpeg => "image/jpeg",
            Self::ImageWebp => "image/webp",
            Self::TextPlain => "text/plain",
            Self::ApplicationPdf => "application/pdf",
            Self::ApplicationOctetStream => "application/octet-stream",
        }
    }

    /// True ONLY for safe raster image formats permitted for inline preview.
    pub fn is_safe_raster_preview(self) -> bool {
        matches!(self, Self::ImagePng | Self::ImageJpeg | Self::ImageWebp)
    }
}

/// Sniff MIME type strictly from raw content bytes (never trusting extensions or headers).
///
/// Active markup (`<svg`, `<?xml`, `<!doctype`, `<html`, `<script`, or any leading `<`)
/// is ALWAYS downgraded to [`AllowedMime::ApplicationOctetStream`].
pub fn sniff_mime(bytes: &[u8]) -> AllowedMime {
    if bytes.len() >= 16 && &bytes[0..8] == b"\x89PNG\r\n\x1a\n" && &bytes[12..16] == b"IHDR" {
        return AllowedMime::ImagePng;
    }
    if bytes.len() >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF {
        return AllowedMime::ImageJpeg;
    }
    if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        return AllowedMime::ImageWebp;
    }
    if bytes.len() >= 5 && &bytes[0..5] == b"%PDF-" {
        return AllowedMime::ApplicationPdf;
    }

    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let trimmed = stripped
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |idx| &stripped[idx..]);
    if trimmed.starts_with(b"<") {
        return AllowedMime::ApplicationOctetStream;
    }
    let head_len = trimmed.len().min(1024);
    let head_lower: Vec<u8> = trimmed[..head_len]
        .iter()
        .map(|b| b.to_ascii_lowercase())
        .collect();
    if head_lower.windows(4).any(|w| w == b"<svg")
        || head_lower.windows(7).any(|w| w == b"<script")
        || head_lower.windows(5).any(|w| w == b"<html")
        || head_lower.windows(5).any(|w| w == b"<?xml")
        || head_lower.windows(9).any(|w| w == b"<!doctype")
    {
        return AllowedMime::ApplicationOctetStream;
    }

    if !bytes.contains(&0) && std::str::from_utf8(bytes).is_ok() {
        return AllowedMime::TextPlain;
    }
    AllowedMime::ApplicationOctetStream
}

fn is_windows_reserved_stem(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    matches!(
        stem.as_str(),
        "CON"
            | "PRN"
            | "AUX"
            | "NUL"
            | "COM1"
            | "COM2"
            | "COM3"
            | "COM4"
            | "COM5"
            | "COM6"
            | "COM7"
            | "COM8"
            | "COM9"
            | "LPT1"
            | "LPT2"
            | "LPT3"
            | "LPT4"
            | "LPT5"
            | "LPT6"
            | "LPT7"
            | "LPT8"
            | "LPT9"
    )
}

/// Strictly validate an attachment filename (rejecting traversal, separators, bidi, control chars,
/// leading/trailing dots/spaces, oversized names, and Windows reserved device stems).
pub fn validate_attachment_filename(name: &str) -> Result<(), CryptoError> {
    if name.is_empty()
        || name != name.trim()
        || name.starts_with('.')
        || name.ends_with('.')
        || name.contains("..")
        || name.chars().count() > MAX_ATTACHMENT_NAME_CHARS
    {
        return Err(CryptoError::InvalidTransition(
            "invalid attachment filename".into(),
        ));
    }
    if name.chars().any(|c| {
        matches!(c, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
            || c.is_control()
            || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }) {
        return Err(CryptoError::InvalidTransition(
            "attachment filename contains forbidden characters".into(),
        ));
    }
    if is_windows_reserved_stem(name) {
        return Err(CryptoError::InvalidTransition(
            "attachment filename uses a reserved Windows device name".into(),
        ));
    }
    Ok(())
}

/// Trim outer whitespace and validate an attachment filename strictly.
pub fn clean_attachment_filename(raw: &str) -> Result<String, CryptoError> {
    let trimmed = raw.trim();
    validate_attachment_filename(trimmed)?;
    Ok(trimmed.to_owned())
}

/// Encryption scope key for an attachment (standard project channel vs private channel).
#[derive(Clone, Copy, Debug)]
pub enum AttachmentScopeKey<'a> {
    Social(&'a SocialEpochKey),
    PrivateChannel(&'a ChannelEpochKey),
}

/// Reference to a single encrypted attachment chunk stored content-addressed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentChunkRef {
    pub blob_id: [u8; 32],
    pub ciphertext_hash: [u8; 32],
}

/// Signed metadata describing an encrypted attachment inside a chat or private-channel message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentMeta {
    pub attachment_id: Uuid,
    pub channel_id: String,
    pub display_name: String,
    pub plaintext_blake3: [u8; 32],
    pub byte_len: u64,
    pub sniffed_mime: AllowedMime,
    pub chunk_refs: Vec<AttachmentChunkRef>,
}

fn derive_chunk_key(
    scope: AttachmentScopeKey<'_>,
    repo_id: Uuid,
    channel_id: &str,
    attachment_id: Uuid,
    chunk_index: u32,
) -> Zeroizing<[u8; 32]> {
    let (root, label) = match scope {
        AttachmentScopeKey::Social(k) => (k.secret_bytes(), SOCIAL_ATT_CHUNK_LABEL),
        AttachmentScopeKey::PrivateChannel(k) => (k.secret_bytes(), PRIVATE_ATT_CHUNK_LABEL),
    };
    let mut hasher = blake3::Hasher::new_keyed(root);
    hasher.update(label);
    hasher.update(repo_id.as_bytes());
    hasher.update(&(channel_id.len() as u64).to_be_bytes());
    hasher.update(channel_id.as_bytes());
    hasher.update(attachment_id.as_bytes());
    hasher.update(&chunk_index.to_be_bytes());
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn derive_chunk_blob_id(chunk_key: &[u8; 32], plaintext_chunk: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(chunk_key);
    hasher.update(ATT_BLOB_ID_LABEL);
    hasher.update(&(plaintext_chunk.len() as u64).to_be_bytes());
    hasher.update(plaintext_chunk);
    *hasher.finalize().as_bytes()
}

fn attachment_aad(repo_id: Uuid, project_epoch: u64) -> AadContext {
    AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id,
        epoch: project_epoch,
        object_type: ObjectType::AttachmentBlob,
    }
}

fn envelope_ciphertext_hash(env: &EncryptedEnvelope) -> Result<[u8; 32], CryptoError> {
    let encoded =
        postcard::to_stdvec(env).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    Ok(*blake3::hash(&encoded).as_bytes())
}

type SealedAttachment = (AttachmentMeta, Vec<([u8; 32], EncryptedEnvelope)>);

/// Split `plaintext` into `<= 1 MiB` chunks, encrypt each under `scope`, and return signed
/// [`AttachmentMeta`] alongside `(blob_id, EncryptedEnvelope)` chunks.
pub fn seal_attachment_chunks(
    repo_id: Uuid,
    project_epoch: u64,
    channel_id: &str,
    display_name: &str,
    scope: AttachmentScopeKey<'_>,
    plaintext: &[u8],
) -> Result<SealedAttachment, CryptoError> {
    if plaintext.is_empty() || (plaintext.len() as u64) > MAX_ATTACHMENT_BYTES {
        return Err(CryptoError::InvalidTransition(
            "attachment size must be between 1 byte and 16 MiB".into(),
        ));
    }
    let clean_name = clean_attachment_filename(display_name)?;
    let sniffed_mime = sniff_mime(plaintext);
    let plaintext_blake3 = *blake3::hash(plaintext).as_bytes();
    let attachment_id = Uuid::new_v4();
    let aad = attachment_aad(repo_id, project_epoch);

    let mut chunk_refs = Vec::new();
    let mut chunks = Vec::new();
    for (idx, slice) in plaintext.chunks(MAX_ATTACHMENT_CHUNK_BYTES).enumerate() {
        let chunk_index = u32::try_from(idx)
            .map_err(|_| CryptoError::InvalidTransition("too many attachment chunks".into()))?;
        let chunk_key = derive_chunk_key(scope, repo_id, channel_id, attachment_id, chunk_index);
        let blob_id = derive_chunk_blob_id(&chunk_key, slice);
        let envelope = seal_envelope(&chunk_key, aad, slice)?;
        let ciphertext_hash = envelope_ciphertext_hash(&envelope)?;
        chunk_refs.push(AttachmentChunkRef {
            blob_id,
            ciphertext_hash,
        });
        chunks.push((blob_id, envelope));
    }

    let meta = AttachmentMeta {
        attachment_id,
        channel_id: channel_id.to_owned(),
        display_name: clean_name,
        plaintext_blake3,
        byte_len: plaintext.len() as u64,
        sniffed_mime,
        chunk_refs,
    };
    Ok((meta, chunks))
}

/// Verify chunk hashes, decrypt, check total plaintext digest, and re-verify magic-byte MIME.
pub fn open_attachment_chunks(
    repo_id: Uuid,
    project_epoch: u64,
    expected_channel_id: &str,
    meta: &AttachmentMeta,
    scope: AttachmentScopeKey<'_>,
    envelopes: &HashMap<[u8; 32], EncryptedEnvelope>,
) -> Result<Vec<u8>, CryptoError> {
    if meta.channel_id != expected_channel_id {
        return Err(CryptoError::AuthenticationFailed);
    }
    if meta.byte_len == 0 || meta.byte_len > MAX_ATTACHMENT_BYTES {
        return Err(CryptoError::InvalidTransition(
            "attachment byte_len out of bounds".into(),
        ));
    }
    validate_attachment_filename(&meta.display_name)?;
    let expected_chunks = (meta.byte_len as usize).div_ceil(MAX_ATTACHMENT_CHUNK_BYTES);
    if meta.chunk_refs.is_empty() || meta.chunk_refs.len() != expected_chunks {
        return Err(CryptoError::InvalidTransition(
            "attachment chunk count mismatch".into(),
        ));
    }

    let expected_aad = attachment_aad(repo_id, project_epoch);
    let mut out = Vec::with_capacity(meta.byte_len as usize);
    for (idx, cref) in meta.chunk_refs.iter().enumerate() {
        let chunk_index = u32::try_from(idx)
            .map_err(|_| CryptoError::InvalidTransition("too many attachment chunks".into()))?;
        let env = envelopes
            .get(&cref.blob_id)
            .ok_or(CryptoError::AuthenticationFailed)?;
        if envelope_ciphertext_hash(env)? != cref.ciphertext_hash {
            return Err(CryptoError::AuthenticationFailed);
        }
        let chunk_key = derive_chunk_key(
            scope,
            repo_id,
            expected_channel_id,
            meta.attachment_id,
            chunk_index,
        );
        let plain = Zeroizing::new(open_envelope(&chunk_key, &expected_aad, env)?);
        if (out.len() as u64).saturating_add(plain.len() as u64) > meta.byte_len {
            return Err(CryptoError::AuthenticationFailed);
        }
        out.extend_from_slice(&plain);
    }

    if (out.len() as u64) != meta.byte_len {
        return Err(CryptoError::AuthenticationFailed);
    }
    if *blake3::hash(&out).as_bytes() != meta.plaintext_blake3 {
        return Err(CryptoError::AuthenticationFailed);
    }
    if sniff_mime(&out) != meta.sniffed_mime {
        return Err(CryptoError::AuthenticationFailed);
    }
    Ok(out)
}
