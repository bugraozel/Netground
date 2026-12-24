//! Pseudonymous identity registration, Hybrid PQC challenge-response auth, and bearer sessions.

use axum::http::{header::AUTHORIZATION, HeaderMap};
use ng_crypto::{HybridVerifyingKey, MemberEntry};
use ng_sync::{
    auth_challenge_message, ChallengeRequest, ChallengeResponse, RegisterRequest, VerifyRequest,
    VerifyResponse, AUTH_CHALLENGE_SIG_DOMAIN,
};
use rand::RngExt;
use uuid::Uuid;

use crate::db::Database;
use crate::{hex_encode, now_unix, ApiError};

const CHALLENGE_TTL_SECS: i64 = 60;
const SESSION_TTL_SECS: i64 = 24 * 60 * 60;
const MAX_MLDSA_VK_BYTES: usize = 4096;

/// Verified identity resolved from an `Authorization: Bearer <token>` header.
#[derive(Clone, Debug)]
pub struct AuthenticatedUser {
    pub pubkey_hash: [u8; 32],
    pub verifying_key: HybridVerifyingKey,
}

/// Register a pseudonymous `(pubkey_hash, verifying_key)` pair, checking invite code if configured.
pub async fn register_identity(
    db: &Database,
    expected_invite: Option<&str>,
    req: RegisterRequest,
) -> Result<(), ApiError> {
    if let Some(expected) = expected_invite {
        let provided = req.invite_code.as_deref().unwrap_or("");
        if !ct_eq_hashed(expected.as_bytes(), provided.as_bytes()) {
            return Err(ApiError::Forbidden("invalid or missing invite code".into()));
        }
    }

    if req.pubkey_hash == [0u8; 32] {
        return Err(ApiError::BadRequest("pubkey_hash must not be zero".into()));
    }
    if req.verifying_key.mldsa_vk.is_empty()
        || req.verifying_key.mldsa_vk.len() > MAX_MLDSA_VK_BYTES
    {
        return Err(ApiError::BadRequest(
            "invalid mldsa verifying key length".into(),
        ));
    }

    let vk_bytes = postcard::to_stdvec(&req.verifying_key)
        .map_err(|e| ApiError::Internal(format!("failed to encode verifying key: {e}")))?;
    db.register_identity(&req.pubkey_hash, &vk_bytes, now_unix())
        .await
}

/// Issue a fresh 32-byte random single-use authentication challenge (`TTL 60s`).
pub async fn issue_challenge(
    db: &Database,
    req: ChallengeRequest,
) -> Result<ChallengeResponse, ApiError> {
    if db
        .get_identity_verifying_key(&req.pubkey_hash)
        .await?
        .is_none()
    {
        return Err(ApiError::Unauthorized);
    }

    let challenge_id = Uuid::new_v4();
    let mut nonce = [0u8; 32];
    rand::rng().fill(&mut nonce);
    let now = now_unix();
    db.store_challenge(
        challenge_id,
        &req.pubkey_hash,
        &nonce,
        now + CHALLENGE_TTL_SECS,
        now,
    )
    .await?;

    Ok(ChallengeResponse {
        challenge_id,
        nonce,
    })
}

/// Consume a single-use challenge, verify the Hybrid PQC signature, and issue a bearer session.
pub async fn verify_challenge(
    db: &Database,
    req: VerifyRequest,
) -> Result<VerifyResponse, ApiError> {
    let now = now_unix();
    let Some((stored_pubkey_hash, nonce, expires_at_unix)) =
        db.consume_challenge(req.challenge_id).await?
    else {
        return Err(ApiError::Unauthorized);
    };

    if stored_pubkey_hash != req.pubkey_hash || expires_at_unix < now {
        return Err(ApiError::Unauthorized);
    }

    let Some(vk_bytes) = db.get_identity_verifying_key(&req.pubkey_hash).await? else {
        return Err(ApiError::Unauthorized);
    };
    let vk: HybridVerifyingKey = postcard::from_bytes(&vk_bytes)
        .map_err(|e| ApiError::Internal(format!("corrupt stored verifying key: {e}")))?;

    let msg = auth_challenge_message(req.challenge_id, &nonce, &req.pubkey_hash);
    vk.verify(AUTH_CHALLENGE_SIG_DOMAIN, &msg, &req.signature)
        .map_err(|_| ApiError::Unauthorized)?;

    let mut raw_token = [0u8; 32];
    rand::rng().fill(&mut raw_token);
    let token = hex_encode(&raw_token);
    let token_hash = *blake3::hash(token.as_bytes()).as_bytes();
    db.store_session(&token_hash, &req.pubkey_hash, now + SESSION_TTL_SECS, now)
        .await?;

    Ok(VerifyResponse { token })
}

/// Authenticate a request using the `Authorization: Bearer <token>` HTTP header.
pub async fn authenticate_headers(
    db: &Database,
    headers: &HeaderMap,
) -> Result<AuthenticatedUser, ApiError> {
    let raw = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or(ApiError::Unauthorized)?;
    let token = raw.strip_prefix("Bearer ").ok_or(ApiError::Unauthorized)?;
    if token.is_empty() || token.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(ApiError::Unauthorized);
    }

    let token_hash = *blake3::hash(token.as_bytes()).as_bytes();
    let Some((pubkey_hash, vk_bytes)) = db.get_session_user(&token_hash, now_unix()).await? else {
        return Err(ApiError::Unauthorized);
    };
    let verifying_key: HybridVerifyingKey = postcard::from_bytes(&vk_bytes)
        .map_err(|e| ApiError::Internal(format!("corrupt stored verifying key: {e}")))?;

    Ok(AuthenticatedUser {
        pubkey_hash,
        verifying_key,
    })
}

/// Confirm the authenticated user's registered verifying key matches the member's root key or
/// one of their registered device keys in the authoritative [`ng_crypto::EpochBundle`].
pub fn user_key_matches_member(user: &AuthenticatedUser, member: &MemberEntry) -> bool {
    member.user_public.signing_vk == user.verifying_key
        || member
            .devices
            .iter()
            .any(|dev| dev.signing_vk == user.verifying_key)
}

fn ct_eq_hashed(a: &[u8], b: &[u8]) -> bool {
    let ha = blake3::hash(a);
    let hb = blake3::hash(b);
    let mut diff = 0u8;
    for (x, y) in ha.as_bytes().iter().zip(hb.as_bytes().iter()) {
        diff |= x ^ y;
    }
    diff == 0
}
