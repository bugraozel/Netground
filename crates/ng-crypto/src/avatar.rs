//! Bounded, metadata-stripped, owner-bound encrypted raster profile avatars.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::attachment::{sniff_mime, AllowedMime};
use crate::envelope::{open_envelope, seal_envelope, AadContext, EncryptedEnvelope, ObjectType};
use crate::epoch::SocialEpochKey;
use crate::{CryptoError, PROTOCOL_VERSION};

/// Maximum raw or sanitized profile avatar size (256 KiB).
pub const MAX_AVATAR_BYTES: usize = 256 * 1024;
/// Maximum allowed avatar width or height in pixels.
pub const MAX_AVATAR_DIM: u32 = 512;

const AVATAR_KEY_LABEL: &[u8] = b"netground-v1-profile-avatar-enc\0";
const AVATAR_BLOB_ID_LABEL: &[u8] = b"netground-v1-profile-avatar-id\0";

/// Validated, metadata-stripped raster avatar image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SanitizedAvatar {
    pub mime: AllowedMime,
    pub width: u32,
    pub height: u32,
    pub bytes: Vec<u8>,
    pub plaintext_blake3: [u8; 32],
}

/// Signed metadata describing a member's encrypted profile avatar blob.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileAvatarMeta {
    pub owner_pubkey_hash: [u8; 32],
    pub mime: AllowedMime,
    pub width: u32,
    pub height: u32,
    pub byte_len: u32,
    pub plaintext_blake3: [u8; 32],
    pub blob_id: [u8; 32],
    pub ciphertext_hash: [u8; 32],
}

pub type SealedAvatar = (ProfileAvatarMeta, [u8; 32], EncryptedEnvelope);

fn invalid(msg: &str) -> CryptoError {
    CryptoError::InvalidTransition(msg.into())
}

fn check_dims(width: u32, height: u32) -> Result<(), CryptoError> {
    if width == 0 || height == 0 || width > MAX_AVATAR_DIM || height > MAX_AVATAR_DIM {
        return Err(invalid("avatar dimensions must be between 1x1 and 512x512"));
    }
    Ok(())
}

fn sanitize_png(raw: &[u8]) -> Result<(Vec<u8>, u32, u32), CryptoError> {
    const SIG: &[u8] = b"\x89PNG\r\n\x1a\n";
    if raw.len() < SIG.len() || !raw.starts_with(SIG) {
        return Err(invalid("invalid PNG signature"));
    }
    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(SIG);
    let mut pos = SIG.len();
    let mut width = 0u32;
    let mut height = 0u32;
    let mut saw_ihdr = false;
    let mut saw_idat = false;
    let mut saw_iend = false;

    while pos < raw.len() {
        if pos + 12 > raw.len() {
            return Err(invalid("truncated PNG chunk"));
        }
        let len = u32::from_be_bytes(raw[pos..pos + 4].try_into().unwrap()) as usize;
        let ctype = &raw[pos + 4..pos + 8];
        let chunk_end = pos
            .checked_add(12)
            .and_then(|v| v.checked_add(len))
            .ok_or_else(|| invalid("PNG chunk length overflow"))?;
        if chunk_end > raw.len() {
            return Err(invalid("truncated PNG chunk payload"));
        }
        let data = &raw[pos + 8..pos + 8 + len];
        if !saw_ihdr {
            if ctype != b"IHDR" || len != 13 {
                return Err(invalid("PNG must start with a valid IHDR chunk"));
            }
            width = u32::from_be_bytes(data[0..4].try_into().unwrap());
            height = u32::from_be_bytes(data[4..8].try_into().unwrap());
            check_dims(width, height)?;
            saw_ihdr = true;
            out.extend_from_slice(&raw[pos..chunk_end]);
        } else if ctype == b"IEND" {
            if len != 0 || chunk_end != raw.len() {
                return Err(invalid("invalid trailing bytes after PNG IEND"));
            }
            out.extend_from_slice(&raw[pos..chunk_end]);
            saw_iend = true;
        } else if matches!(ctype, b"PLTE" | b"tRNS" | b"IDAT") {
            if ctype == b"IDAT" {
                saw_idat = true;
            }
            out.extend_from_slice(&raw[pos..chunk_end]);
        }
        // All ancillary metadata chunks (eXIf, tEXt, zTXt, iTXt, tIME, iCCP, etc.) are dropped.
        pos = chunk_end;
    }

    if !saw_ihdr || !saw_idat || !saw_iend {
        return Err(invalid("incomplete PNG image structure"));
    }
    Ok((out, width, height))
}

fn sanitize_jpeg(raw: &[u8]) -> Result<(Vec<u8>, u32, u32), CryptoError> {
    if raw.len() < 4 || raw[0] != 0xFF || raw[1] != 0xD8 {
        return Err(invalid("invalid JPEG SOI header"));
    }
    let mut out = Vec::with_capacity(raw.len());
    out.extend_from_slice(&[0xFF, 0xD8]);
    let mut pos = 2usize;
    let mut dims: Option<(u32, u32)> = None;
    let mut saw_sos = false;

    while pos < raw.len() {
        if raw[pos] != 0xFF {
            return Err(invalid("invalid JPEG marker alignment"));
        }
        while pos < raw.len() && raw[pos] == 0xFF {
            pos += 1;
        }
        if pos >= raw.len() {
            return Err(invalid("truncated JPEG marker"));
        }
        let marker = raw[pos];
        pos += 1;

        if marker == 0xD9 {
            out.extend_from_slice(&[0xFF, 0xD9]);
            break;
        }
        if marker == 0x01 || (0xD0..=0xD7).contains(&marker) {
            out.extend_from_slice(&[0xFF, marker]);
            continue;
        }
        if pos + 2 > raw.len() {
            return Err(invalid("truncated JPEG segment length"));
        }
        let seg_len = u16::from_be_bytes([raw[pos], raw[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > raw.len() {
            return Err(invalid("invalid JPEG segment length"));
        }
        let seg_end = pos + seg_len;
        let payload = &raw[pos + 2..seg_end];

        if marker == 0xDA {
            // SOS: copy header + entropy-coded scan data through EOI.
            if !raw.ends_with(&[0xFF, 0xD9]) {
                return Err(invalid("JPEG missing trailing EOI marker"));
            }
            out.extend_from_slice(&[0xFF, marker]);
            out.extend_from_slice(&raw[pos..]);
            saw_sos = true;
            break;
        }

        // Drop all APP0..APP15 (EXIF/XMP/IPTC/ICC) and COM metadata segments.
        if (0xE0..=0xEF).contains(&marker) || marker == 0xFE {
            pos = seg_end;
            continue;
        }

        if matches!(marker, 0xC0..=0xC2) {
            if payload.len() < 5 {
                return Err(invalid("truncated JPEG SOF segment"));
            }
            let h = u16::from_be_bytes([payload[1], payload[2]]) as u32;
            let w = u16::from_be_bytes([payload[3], payload[4]]) as u32;
            check_dims(w, h)?;
            dims = Some((w, h));
        }

        out.extend_from_slice(&[0xFF, marker]);
        out.extend_from_slice(&raw[pos..seg_end]);
        pos = seg_end;
    }

    let Some((width, height)) = dims else {
        return Err(invalid("JPEG missing SOF dimensions"));
    };
    if !saw_sos {
        return Err(invalid("JPEG missing SOS image stream"));
    }
    Ok((out, width, height))
}

fn sanitize_webp(raw: &[u8]) -> Result<(Vec<u8>, u32, u32), CryptoError> {
    if raw.len() < 12 || &raw[0..4] != b"RIFF" || &raw[8..12] != b"WEBP" {
        return Err(invalid("invalid WebP RIFF header"));
    }
    let mut body = Vec::with_capacity(raw.len() - 12);
    let mut pos = 12usize;
    let mut dims: Option<(u32, u32)> = None;

    while pos < raw.len() {
        if pos + 8 > raw.len() {
            return Err(invalid("truncated WebP chunk"));
        }
        let fourcc = &raw[pos..pos + 4];
        let len = u32::from_le_bytes(raw[pos + 4..pos + 8].try_into().unwrap()) as usize;
        let padded = len + (len & 1);
        let chunk_end = pos
            .checked_add(8)
            .and_then(|v| v.checked_add(padded))
            .ok_or_else(|| invalid("WebP chunk overflow"))?;
        if chunk_end > raw.len() {
            return Err(invalid("truncated WebP chunk payload"));
        }
        let payload = &raw[pos + 8..pos + 8 + len];

        if matches!(fourcc, b"ANIM" | b"ANMF") {
            return Err(invalid("animated WebP avatars are not permitted"));
        }
        if matches!(fourcc, b"EXIF" | b"XMP " | b"ICCP") {
            pos = chunk_end;
            continue;
        }
        if fourcc == b"VP8X" {
            if payload.len() < 10 {
                return Err(invalid("invalid WebP VP8X chunk"));
            }
            let w = 1 + u32::from_le_bytes([payload[4], payload[5], payload[6], 0]);
            let h = 1 + u32::from_le_bytes([payload[7], payload[8], payload[9], 0]);
            check_dims(w, h)?;
            dims = Some((w, h));
            let mut clean = raw[pos..chunk_end].to_vec();
            // Clear ICCP (0x20), EXIF (0x08), XMP (0x04), and ANIM (0x02) flags.
            clean[8] &= !(0x20 | 0x08 | 0x04 | 0x02);
            body.extend_from_slice(&clean);
        } else if fourcc == b"VP8 " {
            if payload.len() < 10 || (payload[0] & 1) != 0 || payload[3..6] != [0x9D, 0x01, 0x2A] {
                return Err(invalid("invalid WebP VP8 keyframe"));
            }
            let w = (u16::from_le_bytes([payload[6], payload[7]]) & 0x3FFF) as u32;
            let h = (u16::from_le_bytes([payload[8], payload[9]]) & 0x3FFF) as u32;
            check_dims(w, h)?;
            dims = Some((w, h));
            body.extend_from_slice(&raw[pos..chunk_end]);
        } else if fourcc == b"VP8L" {
            if payload.len() < 5 || payload[0] != 0x2F {
                return Err(invalid("invalid WebP VP8L header"));
            }
            let bits = u32::from_le_bytes([payload[1], payload[2], payload[3], payload[4]]);
            let w = 1 + (bits & 0x3FFF);
            let h = 1 + ((bits >> 14) & 0x3FFF);
            check_dims(w, h)?;
            dims = Some((w, h));
            body.extend_from_slice(&raw[pos..chunk_end]);
        } else {
            body.extend_from_slice(&raw[pos..chunk_end]);
        }
        pos = chunk_end;
    }

    let Some((width, height)) = dims else {
        return Err(invalid("WebP missing dimensions"));
    };
    let mut out = Vec::with_capacity(12 + body.len());
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&((4 + body.len()) as u32).to_le_bytes());
    out.extend_from_slice(b"WEBP");
    out.extend_from_slice(&body);
    Ok((out, width, height))
}

/// Strictly validate magic bytes, dimensions (`<= 512x512`), size (`<= 256 KiB`),
/// and strip EXIF/XMP/IPTC/text metadata chunks from PNG, JPEG, or WebP avatars.
pub fn sanitize_and_validate_avatar(raw: &[u8]) -> Result<SanitizedAvatar, CryptoError> {
    if raw.is_empty() || raw.len() > MAX_AVATAR_BYTES {
        return Err(invalid("avatar size must be between 1 byte and 256 KiB"));
    }
    let mime = sniff_mime(raw);
    let (bytes, width, height) = match mime {
        AllowedMime::ImagePng => sanitize_png(raw)?,
        AllowedMime::ImageJpeg => sanitize_jpeg(raw)?,
        AllowedMime::ImageWebp => sanitize_webp(raw)?,
        _ => return Err(invalid("avatar must be a valid PNG, JPEG, or WebP image")),
    };
    if bytes.is_empty() || bytes.len() > MAX_AVATAR_BYTES {
        return Err(invalid("sanitized avatar exceeds 256 KiB cap"));
    }
    if sniff_mime(&bytes) != mime {
        return Err(invalid("sanitized avatar MIME verification failed"));
    }
    let plaintext_blake3 = *blake3::hash(&bytes).as_bytes();
    Ok(SanitizedAvatar {
        mime,
        width,
        height,
        bytes,
        plaintext_blake3,
    })
}

fn derive_avatar_key(
    social_key: &SocialEpochKey,
    repo_id: Uuid,
    owner_pubkey_hash: &[u8; 32],
) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_keyed(social_key.secret_bytes());
    hasher.update(AVATAR_KEY_LABEL);
    hasher.update(repo_id.as_bytes());
    hasher.update(owner_pubkey_hash);
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn derive_avatar_blob_id(avatar_key: &[u8; 32], plaintext: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(avatar_key);
    hasher.update(AVATAR_BLOB_ID_LABEL);
    hasher.update(&(plaintext.len() as u64).to_be_bytes());
    hasher.update(plaintext);
    *hasher.finalize().as_bytes()
}

fn avatar_aad(repo_id: Uuid, project_epoch: u64) -> AadContext {
    AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id,
        epoch: project_epoch,
        object_type: ObjectType::ProfileAvatar,
    }
}

fn envelope_ciphertext_hash(env: &EncryptedEnvelope) -> Result<[u8; 32], CryptoError> {
    let encoded =
        postcard::to_stdvec(env).map_err(|e| CryptoError::Serialization(e.to_string()))?;
    Ok(*blake3::hash(&encoded).as_bytes())
}

/// Sanitize, strip metadata, and seal a profile avatar bound to `(repo_id, owner_pubkey_hash)`.
pub fn seal_profile_avatar(
    repo_id: Uuid,
    project_epoch: u64,
    owner_pubkey_hash: [u8; 32],
    social_key: &SocialEpochKey,
    raw_bytes: &[u8],
) -> Result<SealedAvatar, CryptoError> {
    let sanitized = sanitize_and_validate_avatar(raw_bytes)?;
    let key = derive_avatar_key(social_key, repo_id, &owner_pubkey_hash);
    let blob_id = derive_avatar_blob_id(&key, &sanitized.bytes);
    let envelope = seal_envelope(&key, avatar_aad(repo_id, project_epoch), &sanitized.bytes)?;
    let ciphertext_hash = envelope_ciphertext_hash(&envelope)?;
    let meta = ProfileAvatarMeta {
        owner_pubkey_hash,
        mime: sanitized.mime,
        width: sanitized.width,
        height: sanitized.height,
        byte_len: sanitized.bytes.len() as u32,
        plaintext_blake3: sanitized.plaintext_blake3,
        blob_id,
        ciphertext_hash,
    };
    Ok((meta, blob_id, envelope))
}

/// Verify ownership, ciphertext hash, AEAD authentication, digest, and re-validate the raster avatar.
pub fn open_profile_avatar(
    repo_id: Uuid,
    project_epoch: u64,
    expected_owner: &[u8; 32],
    meta: &ProfileAvatarMeta,
    social_key: &SocialEpochKey,
    env: &EncryptedEnvelope,
) -> Result<SanitizedAvatar, CryptoError> {
    if &meta.owner_pubkey_hash != expected_owner {
        return Err(CryptoError::AuthenticationFailed);
    }
    if meta.byte_len == 0 || (meta.byte_len as usize) > MAX_AVATAR_BYTES {
        return Err(invalid("avatar byte_len out of bounds"));
    }
    if envelope_ciphertext_hash(env)? != meta.ciphertext_hash {
        return Err(CryptoError::AuthenticationFailed);
    }
    let key = derive_avatar_key(social_key, repo_id, expected_owner);
    let plain = Zeroizing::new(open_envelope(
        &key,
        &avatar_aad(repo_id, project_epoch),
        env,
    )?);
    if plain.len() != meta.byte_len as usize {
        return Err(CryptoError::AuthenticationFailed);
    }
    if *blake3::hash(&plain).as_bytes() != meta.plaintext_blake3 {
        return Err(CryptoError::AuthenticationFailed);
    }
    let sanitized = sanitize_and_validate_avatar(&plain)?;
    if sanitized.mime != meta.mime
        || sanitized.width != meta.width
        || sanitized.height != meta.height
    {
        return Err(CryptoError::AuthenticationFailed);
    }
    Ok(sanitized)
}
