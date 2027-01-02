//! REST route handlers enforcing auth, roles, Hybrid PQC verification, and atomic CAS.

use std::collections::HashSet;

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header::CONTENT_TYPE, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use ng_crypto::{
    verify_epoch_bundle, AadContext, EpochBundle, MemberEntry, ObjectType, Role, PROTOCOL_VERSION,
};
use ng_social::{verify_event_signature as verify_social_event_sig, SignedSocialEvent};
use ng_sync::{
    ChallengeRequest, ChallengeResponse, CreateRepoRequest, CreateSnapshotRequest,
    DownloadBlobsRequest, PushEpochRequest, PushManifestRequest, PushSocialRequest,
    RegisterRequest, RepoSignal, SignalKind, SnapshotRecord, UploadBlobsRequest, VerifyRequest,
    VerifyResponse, BLOB_CONTENT_TYPE,
};
use ng_vcs::{
    verify_manifest_signature as verify_vcs_manifest_sig, EncryptedBlobChunk, SignedManifest,
    MAX_CHUNK_BYTES,
};
use serde::Deserialize;
use uuid::Uuid;

use crate::auth::{self, AuthenticatedUser};
use crate::db::{load_repo_access_on, BlobChunkMeta};
use crate::{now_unix, ApiError, AppState, MAX_BLOB_BATCH_BYTES};

const MAX_BLOBS_PER_REQUEST: usize = 1024;
const MAX_BLOB_ENVELOPE_OVERHEAD: usize = 1024;
const MAX_SNAPSHOT_LABEL_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
pub struct SinceQuery {
    #[serde(default)]
    pub since: u64,
}

pub async fn register(
    State(state): State<AppState>,
    Json(req): Json<RegisterRequest>,
) -> Result<StatusCode, ApiError> {
    auth::register_identity(&state.db, state.registration_invite_code.as_deref(), req).await?;
    Ok(StatusCode::OK)
}

pub async fn challenge(
    State(state): State<AppState>,
    Json(req): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, ApiError> {
    let resp = auth::issue_challenge(&state.db, req).await?;
    Ok(Json(resp))
}

pub async fn verify(
    State(state): State<AppState>,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<VerifyResponse>, ApiError> {
    let resp = auth::verify_challenge(&state.db, req).await?;
    Ok(Json(resp))
}

pub async fn create_repo(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(req): Json<CreateRepoRequest>,
) -> Result<StatusCode, ApiError> {
    let user = auth::authenticate_headers(&state.db, &headers).await?;
    let initial = &req.initial_epoch;

    verify_epoch_bundle(initial, None)
        .map_err(|e| ApiError::BadRequest(format!("invalid initial epoch bundle: {e}")))?;
    if initial.author_pubkey_hash != user.pubkey_hash {
        return Err(ApiError::Forbidden(
            "initial epoch author does not match authenticated user".into(),
        ));
    }
    let Some(admin) = find_active_member(initial, &user.pubkey_hash) else {
        return Err(ApiError::Forbidden(
            "creator is not in initial members".into(),
        ));
    };
    if admin.role != Role::Admin || !auth::user_key_matches_member(&user, admin) {
        return Err(ApiError::Forbidden(
            "creator key does not match initial Admin member".into(),
        ));
    }

    let bundle_bytes = postcard::to_stdvec(initial)
        .map_err(|e| ApiError::Internal(format!("failed to encode epoch bundle: {e}")))?;
    state
        .db
        .create_repo(initial, &bundle_bytes, now_unix())
        .await?;
    Ok(StatusCode::OK)
}

pub async fn push_epoch(
    State(state): State<AppState>,
    Path(repo_id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<PushEpochRequest>,
) -> Result<StatusCode, ApiError> {
    let user = auth::authenticate_headers(&state.db, &headers).await?;
    if req.next_epoch.repo_id != repo_id {
        return Err(ApiError::BadRequest(
            "URL repo_id does not match next_epoch.repo_id".into(),
        ));
    }
    if req.next_epoch.author_pubkey_hash != user.pubkey_hash {
        return Err(ApiError::Forbidden(
            "next_epoch author does not match authenticated user".into(),
        ));
    }

    let mut tx = state.db.begin_immediate().await?;
    let Some(access) = load_repo_access_on(&mut tx, repo_id, &user.pubkey_hash).await? else {
        return Err(ApiError::NotFound);
    };
    require_role(&access.latest_epoch, access.role, &user, &[Role::Admin])?;
    if req.expected_epoch != access.repo.current_epoch {
        return Err(ApiError::Conflict {
            server_seq: access.repo.current_epoch,
        });
    }
    verify_epoch_bundle(&req.next_epoch, Some(&access.latest_epoch))
        .map_err(|e| ApiError::BadRequest(format!("invalid epoch transition: {e}")))?;

    let bundle_bytes = postcard::to_stdvec(&req.next_epoch)
        .map_err(|e| ApiError::Internal(format!("failed to encode epoch bundle: {e}")))?;
    state
        .db
        .commit_epoch(&mut tx, repo_id, &req.next_epoch, &bundle_bytes, now_unix())
        .await?;
    tx.commit()
        .await
        .map_err(|e| ApiError::Internal(format!("database error: {e}")))?;

    state.signals.publish(RepoSignal {
        repo_id,
        kind: SignalKind::EpochUpdated,
        seq: req.next_epoch.epoch,
    });
    Ok(StatusCode::OK)
}

pub async fn fetch_epochs(
    State(state): State<AppState>,
    Path(repo_id): Path<Uuid>,
    headers: HeaderMap,
    Query(query): Query<SinceQuery>,
) -> Result<Json<Vec<EpochBundle>>, ApiError> {
    let user = auth::authenticate_headers(&state.db, &headers).await?;
    authorize_read(&state, repo_id, &user).await?;
    let epochs = state.db.fetch_epochs(repo_id, query.since).await?;
    Ok(Json(epochs))
}

pub async fn upload_blobs(
    State(state): State<AppState>,
    Path(repo_id): Path<Uuid>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, ApiError> {
    let user = auth::authenticate_headers(&state.db, &headers).await?;
    let content_type = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let media_type = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if media_type != BLOB_CONTENT_TYPE {
        return Err(ApiError::UnsupportedMediaType(format!(
            "expected Content-Type: {BLOB_CONTENT_TYPE}"
        )));
    }

    let access = state
        .db
        .load_repo_access(repo_id, &user.pubkey_hash)
        .await?
        .ok_or(ApiError::NotFound)?;
    require_role(
        &access.latest_epoch,
        access.role,
        &user,
        &[Role::Admin, Role::Member, Role::Moderator],
    )?;

    let req: UploadBlobsRequest = postcard::from_bytes(&body)
        .map_err(|e| ApiError::BadRequest(format!("invalid postcard blob payload: {e}")))?;
    if req.blobs.len() > MAX_BLOBS_PER_REQUEST {
        return Err(ApiError::BadRequest(
            "too many blob chunks in request".into(),
        ));
    }

    for chunk in &req.blobs {
        validate_blob_chunk(repo_id, access.repo.current_epoch, chunk)?;
    }

    let mut metas = Vec::with_capacity(req.blobs.len());
    for chunk in &req.blobs {
        let (file_rel_path, size_bytes) = state.blobs.put_chunk(repo_id, chunk).await?;
        metas.push(BlobChunkMeta {
            blob_id: chunk.blob_id,
            epoch: chunk.epoch,
            file_rel_path,
            size_bytes,
        });
    }
    state
        .db
        .record_blob_chunks(repo_id, &metas, now_unix())
        .await?;
    Ok(StatusCode::OK)
}

pub async fn download_blobs(
    State(state): State<AppState>,
    Path(repo_id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<DownloadBlobsRequest>,
) -> Result<Response, ApiError> {
    let user = auth::authenticate_headers(&state.db, &headers).await?;
    authorize_read(&state, repo_id, &user).await?;

    if req.blob_ids.len() > MAX_BLOBS_PER_REQUEST {
        return Err(ApiError::BadRequest("too many blob_ids requested".into()));
    }

    let mut seen = HashSet::with_capacity(req.blob_ids.len());
    let mut chunks = Vec::new();
    let mut total_bytes: u64 = 0;
    let max_bytes = MAX_BLOB_BATCH_BYTES as u64;

    for blob_id in &req.blob_ids {
        if !seen.insert(*blob_id) {
            continue;
        }
        if let Some((rel_path, size_bytes)) = state.db.lookup_blob_meta(repo_id, blob_id).await? {
            total_bytes = total_bytes
                .checked_add(size_bytes)
                .filter(|&n| n <= max_bytes)
                .ok_or_else(|| {
                    ApiError::BadRequest(
                        "requested blob batch exceeds 32 MiB response limit".into(),
                    )
                })?;
            let chunk = state.blobs.get_chunk(repo_id, blob_id, &rel_path).await?;
            chunks.push(chunk);
        }
    }

    let encoded = postcard::to_stdvec(&chunks)
        .map_err(|e| ApiError::Internal(format!("failed to encode blob response: {e}")))?;
    if encoded.len() > MAX_BLOB_BATCH_BYTES {
        return Err(ApiError::BadRequest(
            "requested blob batch exceeds 32 MiB response limit".into(),
        ));
    }
    let mut resp = (StatusCode::OK, encoded).into_response();
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(BLOB_CONTENT_TYPE));
    Ok(resp)
}

pub async fn push_manifest(
    State(state): State<AppState>,
    Path(repo_id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<PushManifestRequest>,
) -> Result<StatusCode, ApiError> {
    let user = auth::authenticate_headers(&state.db, &headers).await?;
    let manifest = &req.manifest;
    if manifest.repo_id != repo_id {
        return Err(ApiError::BadRequest(
            "URL repo_id does not match manifest.repo_id".into(),
        ));
    }
    if manifest.author_pubkey_hash != user.pubkey_hash {
        return Err(ApiError::Forbidden(
            "manifest author_pubkey_hash does not match authenticated user".into(),
        ));
    }

    let expected_aad = AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id,
        epoch: manifest.epoch,
        object_type: ObjectType::RepoManifest,
    };
    if manifest.encrypted_payload.aad != expected_aad {
        return Err(ApiError::BadRequest("manifest AAD mismatch".into()));
    }

    let mut tx = state.db.begin_immediate().await?;
    let Some(access) = load_repo_access_on(&mut tx, repo_id, &user.pubkey_hash).await? else {
        return Err(ApiError::NotFound);
    };
    let member = require_role(
        &access.latest_epoch,
        access.role,
        &user,
        &[Role::Admin, Role::Member, Role::Moderator],
    )?;
    if manifest.epoch > access.repo.current_epoch {
        return Err(ApiError::BadRequest(
            "manifest epoch exceeds repository current epoch".into(),
        ));
    }
    if manifest.epoch < access.repo.current_epoch {
        return Err(ApiError::Conflict {
            server_seq: access.repo.current_manifest_seq,
        });
    }
    verify_manifest_signature(manifest, member)?;

    if req.expected_seq != access.repo.current_manifest_seq {
        return Err(ApiError::Conflict {
            server_seq: access.repo.current_manifest_seq,
        });
    }
    let expected_next_seq = access
        .repo
        .current_manifest_seq
        .checked_add(1)
        .ok_or_else(|| ApiError::BadRequest("manifest sequence overflow".into()))?;
    if manifest.seq != expected_next_seq {
        return Err(ApiError::BadRequest(format!(
            "manifest seq must equal {expected_next_seq}"
        )));
    }
    if manifest.prev_state_hash != access.repo.latest_manifest_hash {
        return Err(ApiError::BadRequest(
            "manifest prev_state_hash does not match server head".into(),
        ));
    }

    let state_hash = manifest.state_hash();
    let manifest_bytes = postcard::to_stdvec(manifest)
        .map_err(|e| ApiError::Internal(format!("failed to encode manifest: {e}")))?;
    state
        .db
        .commit_manifest(&mut tx, manifest, &state_hash, &manifest_bytes, now_unix())
        .await?;
    tx.commit()
        .await
        .map_err(|e| ApiError::Internal(format!("database error: {e}")))?;

    state.signals.publish(RepoSignal {
        repo_id,
        kind: SignalKind::ManifestUpdated,
        seq: manifest.seq,
    });
    Ok(StatusCode::OK)
}

pub async fn fetch_latest_manifest(
    State(state): State<AppState>,
    Path(repo_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<Option<SignedManifest>>, ApiError> {
    let user = auth::authenticate_headers(&state.db, &headers).await?;
    authorize_read(&state, repo_id, &user).await?;
    let manifest = state.db.fetch_latest_manifest(repo_id).await?;
    Ok(Json(manifest))
}

pub async fn chat_moderation(
    State(state): State<AppState>,
    Path(repo_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let user = auth::authenticate_headers(&state.db, &headers).await?;
    authorize_read(&state, repo_id, &user).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn push_social(
    State(state): State<AppState>,
    Path(repo_id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<PushSocialRequest>,
) -> Result<StatusCode, ApiError> {
    let user = auth::authenticate_headers(&state.db, &headers).await?;
    let event = &req.event;
    if event.repo_id != repo_id {
        return Err(ApiError::BadRequest(
            "URL repo_id does not match event.repo_id".into(),
        ));
    }
    if event.author_pubkey_hash != user.pubkey_hash {
        return Err(ApiError::Forbidden(
            "social event author_pubkey_hash does not match authenticated user".into(),
        ));
    }

    if !event.has_valid_aad() {
        return Err(ApiError::BadRequest("social event AAD mismatch".into()));
    }

    let mut tx = state.db.begin_immediate().await?;
    let Some(access) = load_repo_access_on(&mut tx, repo_id, &user.pubkey_hash).await? else {
        return Err(ApiError::NotFound);
    };
    let member = require_role(
        &access.latest_epoch,
        access.role,
        &user,
        &[Role::Admin, Role::Member, Role::Moderator],
    )?;
    if !ng_social::role_allows_event(member.role, event.encrypted_payload.aad.object_type) {
        return Err(ApiError::Forbidden(
            "social event author lacks the required role".into(),
        ));
    }
    if event.epoch > access.repo.current_epoch {
        return Err(ApiError::BadRequest(
            "social event epoch exceeds repository current epoch".into(),
        ));
    }
    if event.epoch < access.repo.current_epoch {
        return Err(ApiError::Conflict {
            server_seq: access.repo.current_social_seq,
        });
    }
    verify_social_signature(event, member)?;

    if req.expected_seq != access.repo.current_social_seq {
        return Err(ApiError::Conflict {
            server_seq: access.repo.current_social_seq,
        });
    }
    let expected_next_seq = access
        .repo
        .current_social_seq
        .checked_add(1)
        .ok_or_else(|| ApiError::BadRequest("social sequence overflow".into()))?;
    if event.seq != expected_next_seq {
        return Err(ApiError::BadRequest(format!(
            "social event seq must equal {expected_next_seq}"
        )));
    }
    if event.prev_event_hash != access.repo.latest_social_hash {
        return Err(ApiError::BadRequest(
            "social event prev_event_hash does not match server head".into(),
        ));
    }

    let event_hash = event.event_hash();
    let event_bytes = postcard::to_stdvec(event)
        .map_err(|e| ApiError::Internal(format!("failed to encode social event: {e}")))?;
    state
        .db
        .commit_social_event(&mut tx, event, &event_hash, &event_bytes, now_unix())
        .await?;
    tx.commit()
        .await
        .map_err(|e| ApiError::Internal(format!("database error: {e}")))?;

    state.signals.publish(RepoSignal {
        repo_id,
        kind: SignalKind::SocialEventAppended,
        seq: event.seq,
    });
    Ok(StatusCode::OK)
}

pub async fn fetch_social(
    State(state): State<AppState>,
    Path(repo_id): Path<Uuid>,
    headers: HeaderMap,
    Query(query): Query<SinceQuery>,
) -> Result<Json<Vec<SignedSocialEvent>>, ApiError> {
    let user = auth::authenticate_headers(&state.db, &headers).await?;
    authorize_read(&state, repo_id, &user).await?;
    let events = state.db.fetch_social_events(repo_id, query.since).await?;
    Ok(Json(events))
}

pub async fn create_snapshot(
    State(state): State<AppState>,
    Path(repo_id): Path<Uuid>,
    headers: HeaderMap,
    Json(req): Json<CreateSnapshotRequest>,
) -> Result<Json<SnapshotRecord>, ApiError> {
    let user = auth::authenticate_headers(&state.db, &headers).await?;
    if req.label_encrypted.aad.protocol_version != PROTOCOL_VERSION
        || req.label_encrypted.aad.repo_id != repo_id
    {
        return Err(ApiError::BadRequest(
            "snapshot label AAD does not match repo_id/protocol_version".into(),
        ));
    }
    if req.label_encrypted.ciphertext.len() > MAX_SNAPSHOT_LABEL_BYTES {
        return Err(ApiError::BadRequest(
            "encrypted snapshot label exceeds size limit".into(),
        ));
    }

    if i64::try_from(req.manifest_seq).is_err() {
        return Err(ApiError::BadRequest(
            "manifest_seq exceeds SQLite i64 range".into(),
        ));
    }

    let mut tx = state.db.begin_immediate().await?;
    let Some(access) = load_repo_access_on(&mut tx, repo_id, &user.pubkey_hash).await? else {
        return Err(ApiError::NotFound);
    };
    require_role(
        &access.latest_epoch,
        access.role,
        &user,
        &[Role::Admin, Role::Member, Role::Moderator],
    )?;
    if req.label_encrypted.aad.epoch > access.repo.current_epoch {
        return Err(ApiError::BadRequest(
            "snapshot label epoch exceeds repository current epoch".into(),
        ));
    }
    if !state
        .db
        .manifest_exists(&mut tx, repo_id, req.manifest_seq)
        .await?
    {
        return Err(ApiError::NotFound);
    }

    let snapshot_id = Uuid::new_v4();
    let created_at_unix = now_unix();
    let label_bytes = postcard::to_stdvec(&req.label_encrypted)
        .map_err(|e| ApiError::Internal(format!("failed to encode snapshot label: {e}")))?;
    state
        .db
        .insert_snapshot(
            &mut tx,
            snapshot_id,
            repo_id,
            req.manifest_seq,
            created_at_unix,
            &label_bytes,
        )
        .await?;
    tx.commit()
        .await
        .map_err(|e| ApiError::Internal(format!("database error: {e}")))?;

    state.signals.publish(RepoSignal {
        repo_id,
        kind: SignalKind::SnapshotCreated,
        seq: req.manifest_seq,
    });
    Ok(Json(SnapshotRecord {
        snapshot_id,
        repo_id,
        manifest_seq: req.manifest_seq,
        created_at_unix,
        label_encrypted: req.label_encrypted,
    }))
}

pub async fn list_snapshots(
    State(state): State<AppState>,
    Path(repo_id): Path<Uuid>,
    headers: HeaderMap,
) -> Result<Json<Vec<SnapshotRecord>>, ApiError> {
    let user = auth::authenticate_headers(&state.db, &headers).await?;
    authorize_read(&state, repo_id, &user).await?;
    let snaps = state.db.list_snapshots(repo_id).await?;
    Ok(Json(snaps))
}

async fn authorize_read(
    state: &AppState,
    repo_id: Uuid,
    user: &AuthenticatedUser,
) -> Result<(), ApiError> {
    let access = state
        .db
        .load_repo_access(repo_id, &user.pubkey_hash)
        .await?
        .ok_or(ApiError::NotFound)?;
    require_role(
        &access.latest_epoch,
        access.role,
        user,
        &[Role::Admin, Role::Member, Role::ReadOnly, Role::Moderator],
    )?;
    Ok(())
}

#[derive(Deserialize)]
pub struct ProfileQuery {
    epoch: u64,
    after: u64,
    #[serde(default)]
    request: u8,
}

pub async fn fetch_profiles(
    State(state): State<AppState>,
    Path((repo_id, author)): Path<(Uuid, String)>,
    Query(query): Query<ProfileQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let user = auth::authenticate_headers(&state.db, &headers).await?;
    let access = state
        .db
        .load_repo_access(repo_id, &user.pubkey_hash)
        .await?
        .ok_or(ApiError::NotFound)?;
    require_role(
        &access.latest_epoch,
        access.role,
        &user,
        &[Role::Admin, Role::Member, Role::ReadOnly, Role::Moderator],
    )?;
    let author = blake3::Hash::from_hex(author)
        .map_err(|_| ApiError::BadRequest("invalid profile author".into()))?;
    if query.request > 1 {
        return Err(ApiError::BadRequest("invalid profile mailbox".into()));
    }
    let request = query.request == 1;
    if request && access.role != Some(Role::Admin) && author.as_bytes() != &user.pubkey_hash {
        return Err(ApiError::Forbidden("profile request access denied".into()));
    }
    if access.latest_epoch.epoch != query.epoch {
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    let bytes = state
        .db
        .fetch_profile_packet(
            repo_id,
            *author.as_bytes(),
            query.epoch,
            query.after,
            request,
        )
        .await?;
    Ok(match bytes {
        Some(bytes) => ([(CONTENT_TYPE, BLOB_CONTENT_TYPE)], bytes).into_response(),
        None => StatusCode::NO_CONTENT.into_response(),
    })
}

pub async fn publish_profiles(
    State(state): State<AppState>,
    Path(repo_id): Path<Uuid>,
    headers: HeaderMap,
    bytes: Bytes,
) -> Result<StatusCode, ApiError> {
    let user = auth::authenticate_headers(&state.db, &headers).await?;
    let packet: ng_sync::profile_sync::ProfilePacket = postcard::from_bytes(&bytes)
        .map_err(|_| ApiError::BadRequest("invalid profile packet".into()))?;
    if packet.repo_id != repo_id || packet.author != user.pubkey_hash {
        return Err(ApiError::Forbidden("profile author mismatch".into()));
    }
    let mut tx = state.db.begin_immediate().await?;
    let access = load_repo_access_on(&mut tx, repo_id, &user.pubkey_hash)
        .await?
        .ok_or(ApiError::NotFound)?;
    let allowed: &[_] = if packet.is_request() {
        &[Role::Admin, Role::Member, Role::ReadOnly, Role::Moderator]
    } else {
        &[Role::Admin]
    };
    require_role(&access.latest_epoch, access.role, &user, allowed)?;
    packet
        .verify(&access.latest_epoch)
        .map_err(|error| ApiError::Forbidden(error.to_string()))?;
    let changed = crate::db::Database::store_profile_packet(&mut tx, &packet, &bytes).await?;
    tx.commit().await.map_err(crate::db::db_err)?;
    if changed {
        state.signals.publish(RepoSignal {
            repo_id,
            kind: SignalKind::ProfilesUpdated,
            seq: packet.revision,
        });
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) fn require_role<'a>(
    latest_epoch: &'a EpochBundle,
    db_role: Option<Role>,
    user: &AuthenticatedUser,
    allowed: &[Role],
) -> Result<&'a MemberEntry, ApiError> {
    let Some(role) = db_role else {
        return Err(ApiError::Forbidden(
            "not an active repository member".into(),
        ));
    };
    let Some(member) = find_active_member(latest_epoch, &user.pubkey_hash) else {
        return Err(ApiError::Forbidden(
            "not an active repository member".into(),
        ));
    };
    if member.role != role || !allowed.contains(&member.role) {
        return Err(ApiError::Forbidden("insufficient repository role".into()));
    }
    if !auth::user_key_matches_member(user, member) {
        return Err(ApiError::Forbidden(
            "registered key does not match repository member".into(),
        ));
    }
    Ok(member)
}

fn find_active_member<'a>(
    bundle: &'a EpochBundle,
    pubkey_hash: &[u8; 32],
) -> Option<&'a MemberEntry> {
    bundle
        .members
        .iter()
        .find(|m| &m.user_pubkey_hash == pubkey_hash)
}

fn validate_blob_chunk(
    repo_id: Uuid,
    current_epoch: u64,
    chunk: &EncryptedBlobChunk,
) -> Result<(), ApiError> {
    if chunk.epoch > current_epoch {
        return Err(ApiError::BadRequest(
            "blob chunk epoch exceeds repository current epoch".into(),
        ));
    }
    if chunk.envelope.aad.protocol_version != PROTOCOL_VERSION
        || chunk.envelope.aad.repo_id != repo_id
        || chunk.envelope.aad.epoch != chunk.epoch
        || !matches!(
            chunk.envelope.aad.object_type,
            ObjectType::BlobChunk | ObjectType::AttachmentBlob | ObjectType::ProfileAvatar
        )
    {
        return Err(ApiError::BadRequest("blob chunk AAD mismatch".into()));
    }
    if chunk.envelope.ciphertext.len() > MAX_CHUNK_BYTES + MAX_BLOB_ENVELOPE_OVERHEAD {
        return Err(ApiError::BadRequest(
            "blob chunk exceeds maximum size".into(),
        ));
    }
    Ok(())
}

/// Verify a `SignedManifest` against the member's root verifying key or registered device keys.
fn verify_manifest_signature(
    manifest: &SignedManifest,
    member: &MemberEntry,
) -> Result<(), ApiError> {
    if verify_vcs_manifest_sig(manifest, &member.user_public.signing_vk).is_ok() {
        return Ok(());
    }
    for dev in &member.devices {
        if verify_vcs_manifest_sig(manifest, &dev.signing_vk).is_ok() {
            return Ok(());
        }
    }
    Err(ApiError::BadRequest(
        "invalid manifest hybrid signature".into(),
    ))
}

/// Verify a `SignedSocialEvent` against the member's root verifying key or registered device keys.
fn verify_social_signature(
    event: &SignedSocialEvent,
    member: &MemberEntry,
) -> Result<(), ApiError> {
    if verify_social_event_sig(event, &member.user_public.signing_vk).is_ok() {
        return Ok(());
    }
    for dev in &member.devices {
        if verify_social_event_sig(event, &dev.signing_vk).is_ok() {
            return Ok(());
        }
    }
    Err(ApiError::BadRequest(
        "invalid social event hybrid signature".into(),
    ))
}
