//! HTTP + WebSocket [`SyncTransport`] client for the Netground Zero-Knowledge server.

use std::fmt;

use async_trait::async_trait;
use futures_util::StreamExt;
use ng_crypto::{EncryptedEnvelope, EpochBundle, HybridSigningKeypair, HybridVerifyingKey};
use ng_social::SignedSocialEvent;
use ng_vcs::{EncryptedBlobChunk, SignedManifest};
use reqwest::{Response, StatusCode};
use serde::de::DeserializeOwned;
use tokio::sync::{mpsc, RwLock};
use tokio_tungstenite::tungstenite::{
    client::IntoClientRequest,
    http::header::{HeaderValue, AUTHORIZATION},
    Error as WsError, Message,
};
use uuid::Uuid;

use crate::transport::{
    auth_challenge_message, repo_blobs_download_path, repo_blobs_path, repo_epochs_path,
    repo_manifest_latest_path, repo_manifest_path, repo_snapshots_path, repo_social_path,
    ws_repo_path, ChallengeRequest, ChallengeResponse, ConflictResponse, CreateRepoRequest,
    CreateSnapshotRequest, DownloadBlobsRequest, PushEpochRequest, PushManifestRequest,
    PushSocialRequest, RegisterRequest, RepoSignal, SnapshotRecord, SyncTransport,
    UploadBlobsRequest, VerifyRequest, VerifyResponse, AUTH_CHALLENGE_SIG_DOMAIN,
    ROUTE_AUTH_CHALLENGE, ROUTE_AUTH_REGISTER, ROUTE_AUTH_VERIFY, ROUTE_REPOS,
};
use crate::SyncError;

const SIGNAL_CHANNEL_CAPACITY: usize = 64;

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

impl HttpWsTransport {
    /// Construct a new client targeting `base_url` (trailing slashes are trimmed).
    pub fn new(base_url: impl Into<String>) -> Self {
        let base_url = base_url.into().trim_end_matches('/').to_owned();
        Self {
            base_url,
            client: reqwest::Client::new(),
            token: RwLock::new(None),
        }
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

        let (mut ws_stream, _resp) = tokio_tungstenite::connect_async(request)
            .await
            .map_err(map_ws_error)?;

        let (tx, rx) = mpsc::channel(SIGNAL_CHANNEL_CAPACITY);
        tokio::spawn(async move {
            while let Some(item) = ws_stream.next().await {
                match item {
                    Ok(Message::Text(text)) => {
                        let Ok(signal) = serde_json::from_str::<RepoSignal>(text.as_str()) else {
                            break;
                        };
                        if tx.send(signal).await.is_err() {
                            break;
                        }
                    }
                    Ok(Message::Binary(bytes)) => {
                        let Ok(signal) = serde_json::from_slice::<RepoSignal>(&bytes) else {
                            break;
                        };
                        if tx.send(signal).await.is_err() {
                            break;
                        }
                    }
                    Ok(Message::Ping(_)) | Ok(Message::Pong(_)) | Ok(Message::Frame(_)) => continue,
                    Ok(Message::Close(_)) | Err(_) => break,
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
        let body = UploadBlobsRequest {
            blobs: blobs.to_vec(),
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
        parse_json_response(resp).await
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
        resp.json::<T>()
            .await
            .map_err(|e| SyncError::Protocol(format!("invalid JSON response: {e}")))
    } else {
        Err(map_error_response(resp).await)
    }
}

async fn map_error_response(resp: Response) -> SyncError {
    let status = resp.status();
    match status {
        StatusCode::UNAUTHORIZED => SyncError::Unauthorized,
        StatusCode::FORBIDDEN => SyncError::Forbidden,
        StatusCode::NOT_FOUND => SyncError::NotFound,
        StatusCode::CONFLICT => match resp.json::<ConflictResponse>().await {
            Ok(conflict) => SyncError::ConflictRequiresFetch {
                server_seq: conflict.server_seq,
            },
            Err(e) => SyncError::Protocol(format!("409 conflict with invalid body: {e}")),
        },
        _ => {
            let body = resp.text().await.unwrap_or_default();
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
    use ng_vcs::{create_signed_manifest, ManifestPayload};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use tokio_tungstenite::accept_hdr_async;
    use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};

    use super::*;
    use crate::transport::SignalKind;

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

    async fn read_http_request(stream: &mut tokio::net::TcpStream) -> (String, String) {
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
        let body =
            String::from_utf8_lossy(&buf[header_end..header_end + content_length]).into_owned();
        (headers, body)
    }

    async fn write_http_response(
        stream: &mut tokio::net::TcpStream,
        status: &str,
        content_type: &str,
        body: &str,
    ) {
        let raw = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        stream
            .write_all(raw.as_bytes())
            .await
            .expect("write response");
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
    async fn subscribe_repo_signals_delivers_json_and_maps_403_handshake() {
        let repo_id = Uuid::new_v4();
        let expected_signal = RepoSignal {
            repo_id,
            kind: SignalKind::ManifestUpdated,
            seq: 42,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let signal_clone = expected_signal.clone();
        let server = tokio::spawn(async move {
            // 1. Authorized connection receives one signal then closes.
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
            let json = serde_json::to_string(&signal_clone).unwrap();
            ws.send(Message::Text(json.into())).await.unwrap();
            let _ = ws.close(None).await;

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
        assert_eq!(rx.recv().await, None);

        client.set_token("revoked-token".into()).await;
        assert_eq!(
            client.subscribe_repo_signals(repo_id).await.unwrap_err(),
            SyncError::Forbidden
        );

        server.await.unwrap();
    }
}
