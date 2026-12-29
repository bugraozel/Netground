//! Zero-Knowledge relay and encrypted blob storage server for Netground.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ng_sync::{
    ConflictResponse, ROUTE_AUTH_CHALLENGE, ROUTE_AUTH_REGISTER, ROUTE_AUTH_VERIFY, ROUTE_REPOS,
    ROUTE_REPO_BLOBS, ROUTE_REPO_BLOBS_DOWNLOAD, ROUTE_REPO_EPOCHS, ROUTE_REPO_MANIFEST,
    ROUTE_REPO_MANIFEST_LATEST, ROUTE_REPO_SNAPSHOTS, ROUTE_REPO_SOCIAL, ROUTE_WS_REPO,
};
use thiserror::Error;

mod auth;
mod blobs;
mod db;
mod routes;
mod ws;

use blobs::BlobStore;
use db::Database;
use ws::SignalHub;

pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");

const MAX_AUTH_BODY_BYTES: usize = 64 * 1024;
const MAX_DEFAULT_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_EPOCH_OR_MANIFEST_BODY_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_BLOB_BATCH_BYTES: usize = 32 * 1024 * 1024;

/// Configuration for running `ng-server` standalone or embedded in tests.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub bind_addr: SocketAddr,
    pub db_url: String,
    pub blob_dir: PathBuf,
    pub registration_invite_code: Option<String>,
}

/// Startup errors returned by [`build_router`].
#[derive(Debug, Error)]
pub enum ServerError {
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error("configuration error: {0}")]
    Config(String),
}

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) db: Database,
    pub(crate) blobs: BlobStore,
    pub(crate) signals: SignalHub,
    pub(crate) registration_invite_code: Arc<Option<String>>,
}

#[derive(Debug)]
pub(crate) enum ApiError {
    BadRequest(String),
    Unauthorized,
    Forbidden(String),
    NotFound,
    Conflict { server_seq: u64 },
    UnsupportedMediaType(String),
    Internal(String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            Self::BadRequest(msg) => (StatusCode::BAD_REQUEST, msg).into_response(),
            Self::Unauthorized => (StatusCode::UNAUTHORIZED, "unauthorized").into_response(),
            Self::Forbidden(msg) => (StatusCode::FORBIDDEN, msg).into_response(),
            Self::NotFound => (StatusCode::NOT_FOUND, "not found").into_response(),
            Self::Conflict { server_seq } => {
                (StatusCode::CONFLICT, Json(ConflictResponse { server_seq })).into_response()
            }
            Self::UnsupportedMediaType(msg) => {
                (StatusCode::UNSUPPORTED_MEDIA_TYPE, msg).into_response()
            }
            Self::Internal(msg) => {
                eprintln!("ng-server internal error: {msg}");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
            }
        }
    }
}

/// Initialize SQLite storage, blob directory, and WebSocket hub, returning the Axum router.
pub async fn build_router(config: ServerConfig) -> Result<Router, ServerError> {
    tokio::fs::create_dir_all(&config.blob_dir).await?;
    let db = Database::connect(&config.db_url).await?;
    let state = AppState {
        db,
        blobs: BlobStore::new(config.blob_dir),
        signals: SignalHub::new(),
        registration_invite_code: Arc::new(config.registration_invite_code),
    };

    let router = Router::new()
        .route(
            ROUTE_AUTH_REGISTER,
            post(routes::register).layer(DefaultBodyLimit::max(MAX_AUTH_BODY_BYTES)),
        )
        .route(
            ROUTE_AUTH_CHALLENGE,
            post(routes::challenge).layer(DefaultBodyLimit::max(MAX_AUTH_BODY_BYTES)),
        )
        .route(
            ROUTE_AUTH_VERIFY,
            post(routes::verify).layer(DefaultBodyLimit::max(MAX_AUTH_BODY_BYTES)),
        )
        .route(
            ROUTE_REPOS,
            post(routes::create_repo)
                .layer(DefaultBodyLimit::max(MAX_EPOCH_OR_MANIFEST_BODY_BYTES)),
        )
        .route(
            ROUTE_REPO_EPOCHS,
            post(routes::push_epoch)
                .layer(DefaultBodyLimit::max(MAX_EPOCH_OR_MANIFEST_BODY_BYTES))
                .get(routes::fetch_epochs),
        )
        .route(
            ROUTE_REPO_BLOBS,
            post(routes::upload_blobs).layer(DefaultBodyLimit::max(MAX_BLOB_BATCH_BYTES)),
        )
        .route(
            "/v1/repos/{repo_id}/chat-channels",
            get(routes::chat_moderation),
        )
        .route(
            "/v1/repos/{repo_id}/chat-moderation",
            get(routes::chat_moderation),
        )
        .route(ROUTE_REPO_BLOBS_DOWNLOAD, post(routes::download_blobs))
        .route(
            ROUTE_REPO_MANIFEST,
            post(routes::push_manifest)
                .layer(DefaultBodyLimit::max(MAX_EPOCH_OR_MANIFEST_BODY_BYTES)),
        )
        .route(
            ROUTE_REPO_MANIFEST_LATEST,
            get(routes::fetch_latest_manifest),
        )
        .route(
            ROUTE_REPO_SOCIAL,
            post(routes::push_social).get(routes::fetch_social),
        )
        .route(
            ROUTE_REPO_SNAPSHOTS,
            post(routes::create_snapshot).get(routes::list_snapshots),
        )
        .route(
            ng_sync::profile_sync::PROFILE_ROUTE,
            get(routes::fetch_profiles),
        )
        .route(
            ng_sync::profile_sync::PROFILE_UPLOAD_ROUTE,
            axum::routing::put(routes::publish_profiles).layer(DefaultBodyLimit::max(
                ng_sync::profile_sync::MAX_PROFILE_PACKET_BYTES,
            )),
        )
        .route(ROUTE_WS_REPO, get(ws::ws_handler))
        .layer(DefaultBodyLimit::max(MAX_DEFAULT_BODY_BYTES))
        .with_state(state);

    Ok(router)
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub(crate) fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn api_error_internal_hides_raw_error_details() {
        let resp =
            ApiError::Internal("sqlite secret constraint path /tmp/db".into()).into_response();
        assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(resp.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], b"internal server error");
    }
}
