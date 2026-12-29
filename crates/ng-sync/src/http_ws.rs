//! HTTP + WebSocket [`SyncTransport`] client for the Netground Zero-Knowledge server.

use std::fmt;
use std::time::Duration;

use async_trait::async_trait;
use futures_util::StreamExt;
use ng_crypto::{EncryptedEnvelope, EpochBundle, HybridSigningKeypair, HybridVerifyingKey};
use ng_social::SignedSocialEvent;
use ng_vcs::{EncryptedBlobChunk, SignedManifest};
use reqwest::{header::CONTENT_TYPE, redirect::Policy, Response, StatusCode};
use serde::de::DeserializeOwned;
use serde::Serialize;
use tokio::sync::{mpsc, RwLock};
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest,
    http::header::{HeaderValue, AUTHORIZATION},
    protocol::WebSocketConfig,
    Error as WsError, Message,
};
use uuid::Uuid;

use crate::transport::{
    auth_challenge_message, repo_blobs_download_path, repo_blobs_path, repo_epochs_path,
    repo_manifest_latest_path, repo_manifest_path, repo_snapshots_path, repo_social_path,
    ws_repo_path, ChallengeRequest, ChallengeResponse, ConflictResponse, CreateRepoRequest,
    CreateSnapshotRequest, DownloadBlobsRequest, PushEpochRequest, PushManifestRequest,
    PushSocialRequest, RegisterRequest, RepoSignal, SnapshotRecord, SyncTransport, VerifyRequest,
    VerifyResponse, AUTH_CHALLENGE_SIG_DOMAIN, BLOB_CONTENT_TYPE, ROUTE_AUTH_CHALLENGE,
    ROUTE_AUTH_REGISTER, ROUTE_AUTH_VERIFY, ROUTE_REPOS,
};
use crate::SyncError;

const SIGNAL_CHANNEL_CAPACITY: usize = 64;
const HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const WS_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const WS_CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
const WS_MAX_MESSAGE_BYTES: usize = 64 * 1024;
const WS_MAX_FRAME_BYTES: usize = 64 * 1024;
const MAX_ERROR_BODY_BYTES: usize = 4 * 1024;
const MAX_JSON_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
const MAX_BLOB_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

#[derive(Serialize)]
struct UploadBlobsRequestRef<'a> {
    blobs: &'a [EncryptedBlobChunk],
}

/// `reqwest` + `tokio-tungstenite` client implementing [`SyncTransport`] and live WS signals.
pub struct HttpWsTransport {
    base_url: String,
    client: reqwest::Client,
    token: RwLock<Option<String>>,
}

impl fmt::Debug for HttpWsTransport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpWsTransport")
            .field("base_url", &self.base_url)
            .finish_non_exhaustive()
    }
}

/// Validate and normalize a Netground server base URL.
///
/// Allows `https://` for any valid host, and `http://` only for loopback hosts
/// (`127.0.0.0/8`, `localhost`, `[::1]`) unless `allow_insecure_http` is `true`.
/// Rejects whitespace/control characters, non-`http(s)` schemes, empty hosts,
/// userinfo (`@`), query strings (`?`), fragments (`#`), and non-empty paths.
pub fn validate_server_url(raw: &str, allow_insecure_http: bool) -> Result<String, SyncError> {
    if raw.chars().any(char::is_control) {
        return Err(SyncError::InvalidUrl(
            "server URL must not contain control characters".into(),
        ));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return Err(SyncError::InvalidUrl(
            "server URL must not be empty or contain whitespace".into(),
        ));
    }

    let Some((raw_scheme, after_scheme)) = trimmed.split_once("://") else {
        return Err(SyncError::InvalidUrl(format!(
            "server URL '{trimmed}' must start with http:// or https://"
        )));
    };
    if !raw_scheme.eq_ignore_ascii_case("http") && !raw_scheme.eq_ignore_ascii_case("https") {
        return Err(SyncError::InvalidUrl(format!(
            "unsupported server URL scheme '{raw_scheme}://'; expected https:// (or loopback http://)"
        )));
    }

    let authority_end = after_scheme
        .find(['/', '\\', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    let tail = &after_scheme[authority_end..];
    if authority.contains('@') {
        return Err(SyncError::InvalidUrl(
            "server URL must not contain userinfo ('@')".into(),
        ));
    }
    if tail.contains('?') {
        return Err(SyncError::InvalidUrl(
            "server URL must not contain query parameters ('?')".into(),
        ));
    }
    if tail.contains('#') {
        return Err(SyncError::InvalidUrl(
            "server URL must not contain a fragment ('#')".into(),
        ));
    }
    if tail.chars().any(|c| c != '/') {
        return Err(SyncError::InvalidUrl(format!(
            "server URL '{trimmed}' must not contain a non-empty path"
        )));
    }

    let parsed = reqwest::Url::parse(trimmed)
        .map_err(|e| SyncError::InvalidUrl(format!("invalid server URL '{trimmed}': {e}")))?;
    let scheme = parsed.scheme();
    if scheme != "http" && scheme != "https" {
        return Err(SyncError::InvalidUrl(format!(
            "unsupported server URL scheme '{scheme}://'; expected https:// (or loopback http://)"
        )));
    }
    if parsed.cannot_be_a_base() {
        return Err(SyncError::InvalidUrl(format!(
            "invalid server URL '{trimmed}'"
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(SyncError::InvalidUrl(
            "server URL must not contain userinfo ('@')".into(),
        ));
    }
    if parsed.query().is_some() {
        return Err(SyncError::InvalidUrl(
            "server URL must not contain query parameters ('?')".into(),
        ));
    }
    if parsed.fragment().is_some() {
        return Err(SyncError::InvalidUrl(
            "server URL must not contain a fragment ('#')".into(),
        ));
    }
    if parsed.path().chars().any(|c| c != '/') {
        return Err(SyncError::InvalidUrl(format!(
            "server URL '{trimmed}' must not contain a non-empty path"
        )));
    }

    let host = parsed.host_str().filter(|h| !h.is_empty()).ok_or_else(|| {
        SyncError::InvalidUrl(format!("server URL '{trimmed}' has an empty host"))
    })?;
    if scheme == "http" && !is_loopback_host(host) && !allow_insecure_http {
        return Err(SyncError::InvalidUrl(format!(
            "insecure http:// URL '{trimmed}' is only allowed for loopback hosts (127.0.0.1, localhost, [::1]); use https:// for remote servers (or pass --allow-insecure-http / set allow_insecure_http=true for local development)"
        )));
    }

    Ok(parsed.as_str().trim_end_matches('/').to_owned())
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    unbracketed
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

impl HttpWsTransport {
    /// Construct a validated client targeting `base_url`.
    ///
    /// Allows `https://` for any valid host, and `http://` only for loopback hosts
    /// (`127.0.0.0/8`, `localhost`, `[::1]`) unless `allow_insecure_http` is `true`.
    pub fn try_new(
        base_url: impl AsRef<str>,
        allow_insecure_http: bool,
    ) -> Result<Self, SyncError> {
        let base_url = validate_server_url(base_url.as_ref(), allow_insecure_http)?;
        let client = reqwest::Client::builder()
            .connect_timeout(HTTP_CONNECT_TIMEOUT)
            .timeout(HTTP_REQUEST_TIMEOUT)
            .redirect(Policy::none())
            .build()
            .expect("reqwest client configuration is valid");
        Ok(Self {
            base_url,
            client,
            token: RwLock::new(None),
        })
    }

    /// Construct a new client targeting `base_url` (trailing slashes are trimmed).
    ///
    /// Panics if `base_url` is invalid or uses plaintext `http://` for a non-loopback host;
    /// prefer [`Self::try_new`] when handling user-configured or untrusted server URLs.
    pub fn new(base_url: impl Into<String>) -> Self {
        let raw = base_url.into();
        Self::try_new(&raw, false).unwrap_or_else(|err| panic!("invalid server URL: {err}"))
    }

    /// Return the normalized server base URL without trailing slashes.
    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    /// Install or replace the session bearer token attached to authenticated requests.
    pub async fn set_token(&self, token: String) {
        *self.token.write().await = Some(token);
    }

    /// Subscribe to real-time JSON [`RepoSignal`] notifications on `/v1/ws/{repo_id}`.
    pub async fn subscribe_repo_signals(
        &self,
        repo_id: Uuid,
    ) -> Result<mpsc::Receiver<RepoSignal>, SyncError> {
        let token = self.require_token().await?;
        let ws_url = ws_url_for_repo(&self.base_url, repo_id)?;

        let mut request = ws_url
            .as_str()
            .into_client_request()
            .map_err(|e| SyncError::Protocol(format!("invalid websocket URL: {e}")))?;
        let auth_header = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|e| SyncError::Protocol(format!("invalid authorization header: {e}")))?;
        request.headers_mut().insert(AUTHORIZATION, auth_header);

        let ws_config = WebSocketConfig::default()
            .max_message_size(Some(WS_MAX_MESSAGE_BYTES))
            .max_frame_size(Some(WS_MAX_FRAME_BYTES));
        let (mut ws_stream, _resp) = tokio::time::timeout(
            WS_CONNECT_TIMEOUT,
            tokio_tungstenite::connect_async_with_config(request, Some(ws_config), false),
        )
        .await
        .map_err(|_| SyncError::Network("websocket handshake timed out".into()))?
        .map_err(map_ws_error)?;

        let (tx, rx) = mpsc::channel(SIGNAL_CHANNEL_CAPACITY);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = tx.closed() => {
                        let _ = tokio::time::timeout(WS_CLOSE_TIMEOUT, ws_stream.close(None)).await;
                        break;
                    }
                    item = ws_stream.next() => {
                        let Some(item) = item else { break; };
                        match item {
                            Ok(Message::Text(text)) => {
                                let Ok(signal) = serde_json::from_str::<RepoSignal>(text.as_str()) else {
                                    break;
                                };
                                if signal.repo_id != repo_id {
                                    continue;
                                }
                                if tx.send(signal).await.is_err() {
                                    break;
                                }
                            }
                            Ok(Message::Binary(bytes)) => {
                                let Ok(signal) = serde_json::from_slice::<RepoSignal>(&bytes) else {
                                    break;
                                };
                                if signal.repo_id != repo_id {
                                    continue;
                                }
                                if tx.send(signal).await.is_err() {
                                    break;
                                }
                            }
                            Ok(Message::Ping(_)) | Ok(Message::Pong(_)) | Ok(Message::Frame(_)) => continue,
                            Ok(Message::Close(_)) | Err(_) => break,
                        }
                    }
                }
            }
        });

        Ok(rx)
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base_url, path)
    }

    async fn require_token(&self) -> Result<String, SyncError> {
        self.token
            .read()
            .await
            .clone()
            .ok_or(SyncError::Unauthorized)
    }
}

#[async_trait]
impl SyncTransport for HttpWsTransport {
    async fn supports_chat_moderation(&self, repo_id: Uuid) -> Result<bool, SyncError> {
        let response = self
            .client
            .get(self.url(&format!("/v1/repos/{repo_id}/chat-moderation")))
            .bearer_auth(self.require_token().await?)
            .send()
            .await
            .map_err(|error| SyncError::Network(error.to_string()))?;
        match response.status() {
            StatusCode::NO_CONTENT => Ok(true),
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED => Ok(false),
            _ => Err(map_error_response(response).await),
        }
    }

    async fn supports_chat_channels(&self, repo_id: Uuid) -> Result<bool, SyncError> {
        let response = self
            .client
            .get(self.url(&format!("/v1/repos/{repo_id}/chat-channels")))
            .bearer_auth(self.require_token().await?)
            .send()
            .await
            .map_err(|error| SyncError::Network(error.to_string()))?;
        match response.status() {
            StatusCode::NO_CONTENT => Ok(true),
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED => Ok(false),
            _ => Err(map_error_response(response).await),
        }
    }

    async fn fetch_profiles(
        &self,
        repo_id: Uuid,
        author: [u8; 32],
        epoch: u64,
        revision: u64,
        request: bool,
    ) -> Result<Option<crate::profile_sync::ProfilePacket>, SyncError> {
        use std::fmt::Write as _;
        let mut hex = String::with_capacity(64);
        for byte in author {
            let _ = write!(hex, "{byte:02x}");
        }
        let response = self
            .client
            .get(self.url(&format!("/repos/{repo_id}/profiles/{hex}")))
            .query(&[
                ("epoch", epoch),
                ("after", revision),
                ("request", u64::from(request)),
            ])
            .bearer_auth(self.require_token().await?)
            .send()
            .await
            .map_err(|error| SyncError::Network(error.to_string()))?;
        if matches!(
            response.status(),
            StatusCode::NOT_FOUND | StatusCode::NO_CONTENT
        ) {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(map_error_response(response).await);
        }
        let bytes =
            read_capped_success_bytes(response, crate::profile_sync::MAX_PROFILE_PACKET_BYTES)
                .await?;
        postcard::from_bytes(&bytes)
            .map(Some)
            .map_err(|error| SyncError::Protocol(error.to_string()))
    }

    async fn publish_profiles(
        &self,
        packet: &crate::profile_sync::ProfilePacket,
    ) -> Result<(), SyncError> {
        let bytes =
            postcard::to_stdvec(packet).map_err(|error| SyncError::Protocol(error.to_string()))?;
        let response = self
            .client
            .put(self.url(&format!("/repos/{}/profiles", packet.repo_id)))
            .bearer_auth(self.require_token().await?)
            .header(CONTENT_TYPE, BLOB_CONTENT_TYPE)
            .body(bytes)
            .send()
            .await
            .map_err(|error| SyncError::Network(error.to_string()))?;
        if matches!(
            response.status(),
            StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
        ) {
            return Ok(());
        }
        check_empty_response(response).await
    }

    async fn register_identity(
        &self,
        pubkey_hash: [u8; 32],
        verifying_key: &HybridVerifyingKey,
        invite_code: Option<&str>,
    ) -> Result<(), SyncError> {
        let body = RegisterRequest {
            pubkey_hash,
            verifying_key: verifying_key.clone(),
            invite_code: invite_code.map(str::to_owned),
        };
        let resp = self
            .client
            .post(self.url(ROUTE_AUTH_REGISTER))
            .json(&body)
            .send()
            .await
            .map_err(|e| SyncError::Network(e.to_string()))?;
        check_empty_response(resp).await
    }

    async fn authenticate(
        &self,
        pubkey_hash: [u8; 32],
        signer: &HybridSigningKeypair,
    ) -> Result<String, SyncError> {
        let challenge_req = ChallengeRequest { pubkey_hash };
        let challenge_resp = self
            .client
            .post(self.url(ROUTE_AUTH_CHALLENGE))
            .json(&challenge_req)
            .send()
            .await
            .map_err(|e| SyncError::Network(e.to_string()))?;
        let challenge: ChallengeResponse = parse_json_response(challenge_resp).await?;

        let msg = auth_challenge_message(challenge.challenge_id, &challenge.nonce, &pubkey_hash);
        let signature = signer.sign(AUTH_CHALLENGE_SIG_DOMAIN, &msg);

        let verify_req = VerifyRequest {
            challenge_id: challenge.challenge_id,
            pubkey_hash,
            signature,
        };
        let verify_resp = self
            .client
            .post(self.url(ROUTE_AUTH_VERIFY))
            .json(&verify_req)
            .send()
            .await
            .map_err(|e| SyncError::Network(e.to_string()))?;
        let verify: VerifyResponse = parse_json_response(verify_resp).await?;

        self.set_token(verify.token.clone()).await;
        Ok(verify.token)
    }

    async fn create_repo(&self, initial_epoch: &EpochBundle) -> Result<(), SyncError> {
        let token = self.require_token().await?;
        let body = CreateRepoRequest {
            initial_epoch: initial_epoch.clone(),
        };
        let resp = self
            .client
            .post(self.url(ROUTE_REPOS))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .map_err(|e| SyncError::Network(e.to_string()))?;
        check_empty_response(resp).await
    }

    async fn push_epoch(
        &self,
        expected_epoch: u64,
        next_epoch: &EpochBundle,
    ) -> Result<(), SyncError> {
        let token = self.require_token().await?;
        let path = repo_epochs_path(next_epoch.repo_id);
        let body = PushEpochRequest {
            expected_epoch,
            next_epoch: next_epoch.clone(),
        };
        let resp = self
            .client
            .post(self.url(&path))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .map_err(|e| SyncError::Network(e.to_string()))?;
        check_empty_response(resp).await
    }

    async fn fetch_epochs(
        &self,
        repo_id: Uuid,
        since_epoch: u64,
    ) -> Result<Vec<EpochBundle>, SyncError> {
        let token = self.require_token().await?;
        let path = repo_epochs_path(repo_id);
        let resp = self
            .client
            .get(self.url(&path))
            .bearer_auth(token)
            .query(&[("since", since_epoch)])
            .send()
            .await
            .map_err(|e| SyncError::Network(e.to_string()))?;
        parse_json_response(resp).await
    }

    async fn upload_blobs(
        &self,
        repo_id: Uuid,
        blobs: &[EncryptedBlobChunk],
    ) -> Result<(), SyncError> {
        let token = self.require_token().await?;
        let path = repo_blobs_path(repo_id);
        let body = postcard::to_stdvec(&UploadBlobsRequestRef { blobs })
            .map_err(|e| SyncError::Protocol(format!("failed to encode blobs: {e}")))?;
        let resp = self
            .client
            .post(self.url(&path))
            .bearer_auth(token)
            .header(CONTENT_TYPE, BLOB_CONTENT_TYPE)
            .body(body)
            .send()
            .await
            .map_err(|e| SyncError::Network(e.to_string()))?;
        check_empty_response(resp).await
    }

    async fn download_blobs(
        &self,
        repo_id: Uuid,
        blob_ids: &[[u8; 32]],
    ) -> Result<Vec<EncryptedBlobChunk>, SyncError> {
        let token = self.require_token().await?;
        let path = repo_blobs_download_path(repo_id);
        let body = DownloadBlobsRequest {
            blob_ids: blob_ids.to_vec(),
        };
        let resp = self
            .client
            .post(self.url(&path))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .map_err(|e| SyncError::Network(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(map_error_response(resp).await);
        }
        let bytes = read_capped_success_bytes(resp, MAX_BLOB_RESPONSE_BYTES).await?;
        postcard::from_bytes::<Vec<EncryptedBlobChunk>>(&bytes)
            .map_err(|e| SyncError::Protocol(format!("invalid postcard blob response: {e}")))
    }

    async fn push_manifest_cas(
        &self,
        expected_seq: u64,
        manifest: &SignedManifest,
    ) -> Result<(), SyncError> {
        let token = self.require_token().await?;
        let path = repo_manifest_path(manifest.repo_id);
        let body = PushManifestRequest {
            expected_seq,
            manifest: manifest.clone(),
        };
        let resp = self
            .client
            .post(self.url(&path))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .map_err(|e| SyncError::Network(e.to_string()))?;
        check_empty_response(resp).await
    }

    async fn fetch_latest_manifest(
        &self,
        repo_id: Uuid,
    ) -> Result<Option<SignedManifest>, SyncError> {
        let token = self.require_token().await?;
        let path = repo_manifest_latest_path(repo_id);
        let resp = self
            .client
            .get(self.url(&path))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| SyncError::Network(e.to_string()))?;
        parse_json_response(resp).await
    }

    async fn push_social_event(
        &self,
        expected_seq: u64,
        event: &SignedSocialEvent,
    ) -> Result<(), SyncError> {
        let token = self.require_token().await?;
        let path = repo_social_path(event.repo_id);
        let body = PushSocialRequest {
            expected_seq,
            event: event.clone(),
        };
        let resp = self
            .client
            .post(self.url(&path))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .map_err(|e| SyncError::Network(e.to_string()))?;
        check_empty_response(resp).await
    }

    async fn fetch_social_events(
        &self,
        repo_id: Uuid,
        since_seq: u64,
    ) -> Result<Vec<SignedSocialEvent>, SyncError> {
        let token = self.require_token().await?;
        let path = repo_social_path(repo_id);
        let resp = self
            .client
            .get(self.url(&path))
            .bearer_auth(token)
            .query(&[("since", since_seq)])
            .send()
            .await
            .map_err(|e| SyncError::Network(e.to_string()))?;
        parse_json_response(resp).await
    }

    async fn create_snapshot(
        &self,
        repo_id: Uuid,
        manifest_seq: u64,
        label_encrypted: &EncryptedEnvelope,
    ) -> Result<SnapshotRecord, SyncError> {
        let token = self.require_token().await?;
        let path = repo_snapshots_path(repo_id);
        let body = CreateSnapshotRequest {
            manifest_seq,
            label_encrypted: label_encrypted.clone(),
        };
        let resp = self
            .client
            .post(self.url(&path))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .map_err(|e| SyncError::Network(e.to_string()))?;
        parse_json_response(resp).await
    }

    async fn list_snapshots(&self, repo_id: Uuid) -> Result<Vec<SnapshotRecord>, SyncError> {
        let token = self.require_token().await?;
        let path = repo_snapshots_path(repo_id);
        let resp = self
            .client
            .get(self.url(&path))
            .bearer_auth(token)
            .send()
            .await
            .map_err(|e| SyncError::Network(e.to_string()))?;
        parse_json_response(resp).await
    }
}

fn ws_url_for_repo(base_url: &str, repo_id: Uuid) -> Result<String, SyncError> {
    let ws_base = if let Some(rest) = base_url.strip_prefix("http://") {
        format!("ws://{rest}")
    } else if let Some(rest) = base_url.strip_prefix("https://") {
        format!("wss://{rest}")
    } else if base_url.starts_with("ws://") || base_url.starts_with("wss://") {
        base_url.to_owned()
    } else {
        return Err(SyncError::Protocol(format!(
            "unsupported server URL scheme: {base_url}"
        )));
    };
    Ok(format!("{ws_base}{}", ws_repo_path(repo_id)))
}

async fn check_empty_response(resp: Response) -> Result<(), SyncError> {
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(map_error_response(resp).await)
    }
}

async fn parse_json_response<T: DeserializeOwned>(resp: Response) -> Result<T, SyncError> {
    if resp.status().is_success() {
        let bytes = read_capped_success_bytes(resp, MAX_JSON_RESPONSE_BYTES).await?;
        serde_json::from_slice::<T>(&bytes)
            .map_err(|e| SyncError::Protocol(format!("invalid JSON response: {e}")))
    } else {
        Err(map_error_response(resp).await)
    }
}

async fn read_capped_success_bytes(resp: Response, limit: usize) -> Result<Vec<u8>, SyncError> {
    if resp.content_length().is_some_and(|len| len > limit as u64) {
        return Err(SyncError::Protocol(format!(
            "response body exceeds maximum permitted size of {limit} bytes"
        )));
    }
    let bytes = read_bounded_bytes(resp, limit.saturating_add(1)).await?;
    if bytes.len() > limit {
        return Err(SyncError::Protocol(format!(
            "response body exceeds maximum permitted size of {limit} bytes"
        )));
    }
    Ok(bytes)
}

async fn read_bounded_bytes(mut resp: Response, limit: usize) -> Result<Vec<u8>, SyncError> {
    let mut out = Vec::new();
    while out.len() < limit {
        let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| SyncError::Network(e.to_string()))?
        else {
            break;
        };
        let remaining = limit - out.len();
        let take = chunk.len().min(remaining);
        out.extend_from_slice(&chunk[..take]);
        if out.len() >= limit {
            break;
        }
    }
    Ok(out)
}

async fn map_error_response(resp: Response) -> SyncError {
    let status = resp.status();
    match status {
        StatusCode::UNAUTHORIZED => SyncError::Unauthorized,
        StatusCode::FORBIDDEN => SyncError::Forbidden,
        StatusCode::NOT_FOUND => SyncError::NotFound,
        StatusCode::CONFLICT => match read_bounded_bytes(resp, MAX_ERROR_BODY_BYTES).await {
            Ok(bytes) => match serde_json::from_slice::<ConflictResponse>(&bytes) {
                Ok(conflict) => SyncError::ConflictRequiresFetch {
                    server_seq: conflict.server_seq,
                },
                Err(e) => SyncError::Protocol(format!("409 conflict with invalid body: {e}")),
            },
            Err(err) => err,
        },
        _ => {
            let bytes = read_bounded_bytes(resp, MAX_ERROR_BODY_BYTES)
                .await
                .unwrap_or_default();
            let body = String::from_utf8_lossy(&bytes);
            SyncError::Protocol(format!("unexpected HTTP status {status}: {body}"))
        }
    }
}

fn map_ws_error(err: WsError) -> SyncError {
    match err {
        WsError::Http(resp) => match resp.status().as_u16() {
            401 => SyncError::Unauthorized,
            403 => SyncError::Forbidden,
            404 => SyncError::NotFound,
            code => SyncError::Protocol(format!("websocket handshake failed with HTTP {code}")),
        },
        other => SyncError::Network(other.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use futures_util::SinkExt;
    use ng_crypto::VcsEpochKey;
    use ng_vcs::{create_signed_manifest, split_and_encrypt_pack, ManifestPayload};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_hdr_async;
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

    use super::*;
    use crate::transport::{SignalKind, UploadBlobsRequest};

    #[test]
    fn base_url_and_ws_url_conversion() {
        let client = HttpWsTransport::new("http://127.0.0.1:8080///");
        assert_eq!(client.base_url(), "http://127.0.0.1:8080");

        let repo_id = Uuid::new_v4();
        assert_eq!(
            ws_url_for_repo("http://127.0.0.1:8080", repo_id).unwrap(),
            format!("ws://127.0.0.1:8080/v1/ws/{repo_id}")
        );
        assert_eq!(
            ws_url_for_repo("https://relay.example", repo_id).unwrap(),
            format!("wss://relay.example/v1/ws/{repo_id}")
        );
        assert!(matches!(
            ws_url_for_repo("ftp://relay.example", repo_id),
            Err(SyncError::Protocol(_))
        ));
    }

    async fn read_http_request_raw(stream: &mut tokio::net::TcpStream) -> (String, Vec<u8>) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut chunk).await.expect("read request");
            assert!(n > 0, "client closed before sending request");
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while buf.len() < header_end + content_length {
            let n = stream.read(&mut chunk).await.expect("read body");
            assert!(n > 0, "client closed before finishing body");
            buf.extend_from_slice(&chunk[..n]);
        }
        let body = buf[header_end..header_end + content_length].to_vec();
        (headers, body)
    }

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> (String, String) {
        let (headers, body) = read_http_request_raw(stream).await;
        (headers, String::from_utf8_lossy(&body).into_owned())
    }

    async fn write_http_response_bytes(
        stream: &mut tokio::net::TcpStream,
        status: &str,
        content_type: &str,
        body: &[u8],
    ) {
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream
            .write_all(head.as_bytes())
            .await
            .expect("write response headers");
        stream.write_all(body).await.expect("write response body");
    }

    async fn write_http_response(
        stream: &mut tokio::net::TcpStream,
        status: &str,
        content_type: &str,
        body: &str,
    ) {
        write_http_response_bytes(stream, status, content_type, body.as_bytes()).await;
    }

    #[tokio::test]
    async fn authenticate_stores_bearer_token_and_maps_error_statuses() {
        let repo_id = Uuid::new_v4();
        let signer = HybridSigningKeypair::generate();
        let vk = signer.verifying_key().clone();
        let pubkey_hash = [0x5Au8; 32];
        let challenge_id = Uuid::new_v4();
        let nonce = [0x99u8; 32];
        let v_key = VcsEpochKey::generate(0);
        let manifest = create_signed_manifest(
            repo_id,
            &v_key,
            1,
            None,
            &ManifestPayload {
                repo_name: "demo".into(),
                refs: BTreeMap::new(),
                pack_manifest: Vec::new(),
            },
            &signer,
            pubkey_hash,
        )
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1. POST /v1/auth/challenge
            let (mut s, _) = listener.accept().await.unwrap();
            let (hdr, body) = read_http_request(&mut s).await;
            assert!(hdr.starts_with("POST /v1/auth/challenge "));
            let req: ChallengeRequest = serde_json::from_str(&body).unwrap();
            assert_eq!(req.pubkey_hash, pubkey_hash);
            let resp = serde_json::to_string(&ChallengeResponse {
                challenge_id,
                nonce,
            })
            .unwrap();
            write_http_response(&mut s, "200 OK", "application/json", &resp).await;

            // 2. POST /v1/auth/verify
            let (mut s, _) = listener.accept().await.unwrap();
            let (hdr, body) = read_http_request(&mut s).await;
            assert!(hdr.starts_with("POST /v1/auth/verify "));
            let verify_req: VerifyRequest = serde_json::from_str(&body).unwrap();
            assert_eq!(verify_req.challenge_id, challenge_id);
            let expected_msg = auth_challenge_message(challenge_id, &nonce, &pubkey_hash);
            vk.verify(
                AUTH_CHALLENGE_SIG_DOMAIN,
                &expected_msg,
                &verify_req.signature,
            )
            .expect("server verifies client hybrid challenge signature");
            let resp = serde_json::to_string(&VerifyResponse {
                token: "tok-123".into(),
            })
            .unwrap();
            write_http_response(&mut s, "200 OK", "application/json", &resp).await;

            // 3. POST /v1/repos/{id}/manifest -> 409 Conflict
            let (mut s, _) = listener.accept().await.unwrap();
            let (hdr, _) = read_http_request(&mut s).await;
            assert!(hdr.starts_with(&format!("POST /v1/repos/{repo_id}/manifest ")));
            assert!(hdr
                .lines()
                .any(|l| l.eq_ignore_ascii_case("authorization: Bearer tok-123")));
            let resp = serde_json::to_string(&ConflictResponse { server_seq: 7 }).unwrap();
            write_http_response(&mut s, "409 Conflict", "application/json", &resp).await;

            // 4. GET /v1/repos/{id}/manifest/latest -> 200 null
            let (mut s, _) = listener.accept().await.unwrap();
            let (hdr, _) = read_http_request(&mut s).await;
            assert!(hdr.starts_with(&format!("GET /v1/repos/{repo_id}/manifest/latest ")));
            write_http_response(&mut s, "200 OK", "application/json", "null").await;

            // 5. GET /v1/repos/{id}/snapshots -> 403 Forbidden
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut s).await;
            write_http_response(&mut s, "403 Forbidden", "text/plain", "revoked").await;

            // 6. GET /v1/repos/{id}/epochs?since=2 -> 404 Not Found
            let (mut s, _) = listener.accept().await.unwrap();
            let (hdr, _) = read_http_request(&mut s).await;
            assert!(hdr.starts_with(&format!("GET /v1/repos/{repo_id}/epochs?since=2 ")));
            write_http_response(&mut s, "404 Not Found", "text/plain", "missing").await;
        });

        let client = HttpWsTransport::new(format!("http://{addr}"));
        assert_eq!(
            client.fetch_latest_manifest(repo_id).await.unwrap_err(),
            SyncError::Unauthorized
        );

        let token = client.authenticate(pubkey_hash, &signer).await.unwrap();
        assert_eq!(token, "tok-123");

        assert_eq!(
            client.push_manifest_cas(0, &manifest).await.unwrap_err(),
            SyncError::ConflictRequiresFetch { server_seq: 7 }
        );
        assert_eq!(client.fetch_latest_manifest(repo_id).await.unwrap(), None);
        assert_eq!(
            client.list_snapshots(repo_id).await.unwrap_err(),
            SyncError::Forbidden
        );
        assert_eq!(
            client.fetch_epochs(repo_id, 2).await.unwrap_err(),
            SyncError::NotFound
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn upload_and_download_blobs_use_binary_postcard_and_error_body_is_capped() {
        let repo_id = Uuid::new_v4();
        let key = VcsEpochKey::generate(0);
        let (ids, chunks) = split_and_encrypt_pack(repo_id, &key, b"encrypted-pack-bytes").unwrap();
        assert_eq!(chunks.len(), 1);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let expected_chunks = chunks.clone();
        let expected_ids = ids.clone();
        let server = tokio::spawn(async move {
            // 1. POST /v1/repos/{id}/blobs (binary postcard request)
            let (mut s, _) = listener.accept().await.unwrap();
            let (hdr, raw_body) = read_http_request_raw(&mut s).await;
            assert!(hdr.starts_with(&format!("POST /v1/repos/{repo_id}/blobs ")));
            assert!(hdr
                .lines()
                .any(|l| l.eq_ignore_ascii_case("content-type: application/octet-stream")));
            let decoded_req: UploadBlobsRequest = postcard::from_bytes(&raw_body).unwrap();
            let decoded_vec: Vec<EncryptedBlobChunk> = postcard::from_bytes(&raw_body).unwrap();
            assert_eq!(decoded_req.blobs, expected_chunks);
            assert_eq!(decoded_vec, expected_chunks);
            write_http_response(&mut s, "200 OK", "text/plain", "").await;

            // 2. POST /v1/repos/{id}/blobs/download (JSON request, binary postcard response)
            let (mut s, _) = listener.accept().await.unwrap();
            let (hdr, body) = read_http_request(&mut s).await;
            assert!(hdr.starts_with(&format!("POST /v1/repos/{repo_id}/blobs/download ")));
            let dl_req: DownloadBlobsRequest = serde_json::from_str(&body).unwrap();
            assert_eq!(dl_req.blob_ids, expected_ids);
            let resp_bytes = postcard::to_stdvec(&expected_chunks).unwrap();
            write_http_response_bytes(&mut s, "200 OK", BLOB_CONTENT_TYPE, &resp_bytes).await;

            // 3. Oversized 500 error body is truncated to MAX_ERROR_BODY_BYTES.
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut s).await;
            let huge = "X".repeat(MAX_ERROR_BODY_BYTES * 3);
            write_http_response(&mut s, "500 Internal Server Error", "text/plain", &huge).await;
        });

        let client = HttpWsTransport::new(format!("http://{addr}"));
        client.set_token("blob-token".into()).await;
        client.upload_blobs(repo_id, &chunks).await.unwrap();
        let downloaded = client.download_blobs(repo_id, &ids).await.unwrap();
        assert_eq!(downloaded, chunks);

        match client.list_snapshots(repo_id).await.unwrap_err() {
            SyncError::Protocol(msg) => {
                assert!(
                    msg.len() <= MAX_ERROR_BODY_BYTES + 128,
                    "error message was not bounded: {} bytes",
                    msg.len()
                );
            }
            other => panic!("expected SyncError::Protocol, got {other:?}"),
        }

        server.await.unwrap();
    }

    #[tokio::test]
    async fn subscribe_repo_signals_filters_foreign_repo_and_closes_on_rx_drop() {
        let repo_id = Uuid::new_v4();
        let foreign_repo = Uuid::new_v4();
        let foreign_signal = RepoSignal {
            repo_id: foreign_repo,
            kind: SignalKind::EpochUpdated,
            seq: 99,
        };
        let expected_signal = RepoSignal {
            repo_id,
            kind: SignalKind::ManifestUpdated,
            seq: 42,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let signal_clone = expected_signal.clone();
        let (closed_tx, closed_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            // 1. Authorized connection receives one foreign signal, one matching signal, then client drops rx.
            let (stream, _) = listener.accept().await.unwrap();
            let mut ws = accept_hdr_async(stream, |req: &Request, resp: Response| {
                let auth = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok());
                assert_eq!(auth, Some("Bearer good-token"));
                Ok(resp)
            })
            .await
            .unwrap();
            ws.send(Message::Text(
                serde_json::to_string(&foreign_signal).unwrap().into(),
            ))
            .await
            .unwrap();
            ws.send(Message::Text(
                serde_json::to_string(&signal_clone).unwrap().into(),
            ))
            .await
            .unwrap();
            // Dropping rx on the client must cause the server socket to observe close/EOF.
            let observed = tokio::time::timeout(Duration::from_secs(3), ws.next()).await;
            assert!(
                matches!(observed, Ok(Some(Ok(Message::Close(_))) | None)),
                "expected WebSocket close after rx drop, got {observed:?}"
            );
            let _ = closed_tx.send(());

            // 2. Revoked token rejected with 403 Forbidden during handshake.
            let (stream, _) = listener.accept().await.unwrap();
            let err = accept_hdr_async(stream, |req: &Request, _resp: Response| {
                let auth = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok());
                assert_eq!(auth, Some("Bearer revoked-token"));
                let response = ErrorResponse::new(Some("revoked".into()));
                let builder = tokio_tungstenite::tungstenite::http::Response::builder()
                    .status(403)
                    .body(response.into_body())
                    .unwrap();
                Err(builder)
            })
            .await;
            assert!(err.is_err());
        });

        let client = HttpWsTransport::new(format!("http://{addr}"));
        client.set_token("good-token".into()).await;
        let mut rx = client.subscribe_repo_signals(repo_id).await.unwrap();
        assert_eq!(rx.recv().await, Some(expected_signal));
        drop(rx);
        tokio::time::timeout(Duration::from_secs(3), closed_rx)
            .await
            .expect("client task should close WebSocket promptly after rx drop")
            .unwrap();

        client.set_token("revoked-token".into()).await;
        assert_eq!(
            client.subscribe_repo_signals(repo_id).await.unwrap_err(),
            SyncError::Forbidden
        );

        server.await.unwrap();
    }

    #[tokio::test]
    async fn oversized_json_and_blob_success_responses_are_rejected() {
        let repo_id = Uuid::new_v4();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            // 1. Oversized JSON Content-Length (> 16 MiB) rejected before buffering full body.
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut s).await;
            let cl = MAX_JSON_RESPONSE_BYTES + 1;
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {cl}\r\nConnection: close\r\n\r\n"
            );
            let _ = s.write_all(head.as_bytes()).await;

            // 2. Chunked JSON response exceeding 16 MiB without Content-Length.
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut s).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await;
            let piece = vec![b' '; 1024 * 1024];
            let chunk_hdr = format!("{:x}\r\n", piece.len());
            for _ in 0..17 {
                if s.write_all(chunk_hdr.as_bytes()).await.is_err()
                    || s.write_all(&piece).await.is_err()
                    || s.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
            }
            let _ = s.write_all(b"0\r\n\r\n").await;

            // 3. Oversized blob download response (> 32 MiB) via chunked transfer.
            let (mut s, _) = listener.accept().await.unwrap();
            let _ = read_http_request(&mut s).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                )
                .await;
            for _ in 0..33 {
                if s.write_all(chunk_hdr.as_bytes()).await.is_err()
                    || s.write_all(&piece).await.is_err()
                    || s.write_all(b"\r\n").await.is_err()
                {
                    break;
                }
            }
            let _ = s.write_all(b"0\r\n\r\n").await;
        });

        let client = HttpWsTransport::new(format!("http://{addr}"));
        client.set_token("tok".into()).await;

        assert!(matches!(
            client.list_snapshots(repo_id).await.unwrap_err(),
            SyncError::Protocol(msg) if msg.contains("exceeds maximum")
        ));
        assert!(matches!(
            client.list_snapshots(repo_id).await.unwrap_err(),
            SyncError::Protocol(msg) if msg.contains("exceeds maximum")
        ));
        assert!(matches!(
            client.download_blobs(repo_id, &[[1u8; 32]]).await.unwrap_err(),
            SyncError::Protocol(msg) if msg.contains("exceeds maximum")
        ));

        server.await.unwrap();
    }

    #[test]
    fn validate_server_url_enforces_https_for_non_loopback_and_rejects_malformed_urls() {
        // Loopback http:// allowed by default and trailing slashes/whitespace trimmed.
        for (raw, expected) in [
            ("http://127.0.0.1:8443", "http://127.0.0.1:8443"),
            ("  http://127.0.0.1:8443///  ", "http://127.0.0.1:8443"),
            ("http://127.0.0.2:8443", "http://127.0.0.2:8443"),
            ("http://localhost:8443", "http://localhost:8443"),
            ("http://LOCALHOST:8443/", "http://localhost:8443"),
            ("http://[::1]:8443", "http://[::1]:8443"),
            ("http://127.0.0.1:0", "http://127.0.0.1:0"),
            ("https://sync.team.dev", "https://sync.team.dev"),
            ("https://sync.team.dev/", "https://sync.team.dev"),
            ("https://192.168.1.50:8443", "https://192.168.1.50:8443"),
        ] {
            assert_eq!(
                validate_server_url(raw, false).unwrap(),
                expected,
                "expected Ok({expected:?}) for {raw:?}"
            );
        }

        // Non-loopback http:// rejected by default with an HTTPS-required message.
        for remote_http in [
            "http://sync.team.dev",
            "http://example.com:8443",
            "http://192.168.1.50:8443",
            "http://10.0.0.1:8443",
            "http://0.0.0.0:8443",
            "http://[::]:8443",
            "http://127.0.0.1.evil.com",
            "http://127.0.0.1.evil.com:8443",
            "http://[::ffff:127.0.0.1]:8443",
        ] {
            let err = validate_server_url(remote_http, false).unwrap_err();
            assert!(
                matches!(&err, SyncError::InvalidUrl(msg) if msg.contains("https://") && msg.contains("loopback")),
                "expected InvalidUrl requiring https:// for {remote_http:?}, got {err:?}"
            );
        }

        // Explicit opt-in allows non-loopback http://.
        assert_eq!(
            validate_server_url("http://192.168.1.50:8443/", true).unwrap(),
            "http://192.168.1.50:8443"
        );
        assert!(HttpWsTransport::try_new("http://192.168.1.50:8443", false).is_err());
        assert_eq!(
            HttpWsTransport::try_new("http://192.168.1.50:8443/", true)
                .unwrap()
                .base_url(),
            "http://192.168.1.50:8443"
        );

        // Malformed, non-http(s), userinfo, query, fragment, path, and control-char URLs rejected
        // even when allow_insecure_http is true.
        for bad in [
            "",
            "   ",
            "http://",
            "https://",
            "http://:8443",
            "ftp://sync.team.dev",
            "ws://127.0.0.1:8443",
            "https://user:pass@sync.team.dev",
            "http://localhost@evil.com:8443",
            "http://@127.0.0.1:8443",
            "https://:@sync.team.dev",
            "https://sync.team.dev?a=1",
            "https://sync.team.dev?",
            "https://sync.team.dev#frag",
            "https://sync.team.dev#",
            "http://127.0.0.1:8443/foo",
            "http://127.0.0.1:8443/foo?a=1",
            "http://127.0.0.1:8443/foo/../",
            "http://127.0.0.1:8443\\@evil.com",
            "https://sync.team.dev\n",
            "https://sync team.dev",
            "https://sync\t.team.dev",
        ] {
            let err = validate_server_url(bad, true).unwrap_err();
            assert!(
                matches!(err, SyncError::InvalidUrl(_)),
                "expected InvalidUrl for {bad:?}, got {err:?}"
            );
        }
    }
}
