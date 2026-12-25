//! Loopback-only, bearer-authenticated IPC bridge for live `ng-desktop` MCP approvals.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::header::WWW_AUTHENTICATE;
use axum::http::StatusCode;
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use ng_core::{ApprovalAction, CoreError, HumanApprovalGate};
use rand::RngExt;
use reqwest::redirect::Policy as RedirectPolicy;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt as _;
use tokio::runtime::Handle;
use tokio::sync::{broadcast, oneshot, Notify};
use tokio::task::JoinHandle;
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::policy::{normalize_agent_id, write_file_atomic};
use crate::transport_http::{
    hex_encode, validate_bearer_header, validate_host_header, validate_origin_header,
};
use crate::McpError;

/// Discovery file written by [`DesktopApprovalBridge`] under `<state_dir>`.
pub const DESKTOP_APPROVAL_FILE: &str = "desktop_approval.json";

/// Default timeout for awaiting a human approval decision from `ng-desktop`.
pub const DEFAULT_APPROVAL_TIMEOUT_SECS: u64 = 120;

const APPROVAL_ENDPOINT_PATH: &str = "/v1/approval/request";
const CLIENT_AUTH_KDF_CTX: &str = "netground-v1-approval-client-auth";
const SERVER_MAC_KDF_CTX: &str = "netground-v1-approval-server-mac";
const APPROVAL_RESP_MAC_DOMAIN: &[u8] = b"netground-v1-approval-resp-v1";
const MAX_PENDING_APPROVALS: usize = 64;
const MAX_APPROVAL_BODY_BYTES: usize = 64 * 1024;
const MAX_DISCOVERY_FILE_BYTES: u64 = 16 * 1024;
const MAX_RESPONSE_BODY_BYTES: usize = 4 * 1024;
const APPROVAL_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const BROADCAST_CAPACITY: usize = 64;

/// Pending `WriteGuarded` approval request queued for display in `ng-desktop`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingApprovalRequest {
    pub request_id: Uuid,
    pub agent_id: String,
    pub action: ApprovalAction,
    pub created_at_unix: i64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalIpcRequest {
    agent_id: String,
    action: ApprovalAction,
    client_nonce: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApprovalIpcResponse {
    approved: bool,
    request_id: Uuid,
    response_mac: String,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
struct DesktopApprovalDescriptor {
    #[zeroize(skip)]
    addr: String,
    token: String,
    #[zeroize(skip)]
    pid: u32,
}

struct PendingEntry {
    request: PendingApprovalRequest,
    responder: oneshot::Sender<bool>,
}

#[derive(Default)]
struct PendingState {
    closed: bool,
    entries: HashMap<Uuid, PendingEntry>,
}

struct BridgeInner {
    expected_client_auth_hash: blake3::Hash,
    server_mac_key: Zeroizing<[u8; 32]>,
    pending: Mutex<PendingState>,
    broadcaster: broadcast::Sender<PendingApprovalRequest>,
    shutdown: Arc<Notify>,
    approval_timeout: Duration,
}

fn derive_client_auth_token(raw_token: &[u8; 32]) -> Zeroizing<String> {
    let derived = Zeroizing::new(blake3::derive_key(CLIENT_AUTH_KDF_CTX, raw_token));
    Zeroizing::new(hex_encode(&*derived))
}

fn derive_server_mac_key(raw_token: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    Zeroizing::new(blake3::derive_key(SERVER_MAC_KDF_CTX, raw_token))
}

fn decode_hex_32(raw: &str) -> Option<[u8; 32]> {
    if raw.len() != 64 || !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    let (chunks, _) = raw.as_bytes().as_chunks::<2>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let pair = std::str::from_utf8(chunk).ok()?;
        out[idx] = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

fn compute_response_mac(
    server_mac_key: &[u8; 32],
    client_nonce: &[u8; 32],
    request_id: Uuid,
    canonical_agent_id: &str,
    action: &ApprovalAction,
    approved: bool,
) -> Result<[u8; 32], McpError> {
    let action_bytes = serde_json::to_vec(action)
        .map_err(|e| McpError::Protocol(format!("failed to encode approval action: {e}")))?;
    let action_digest = blake3::hash(&action_bytes);

    let mut hasher = blake3::Hasher::new_keyed(server_mac_key);
    hasher.update(APPROVAL_RESP_MAC_DOMAIN);
    hasher.update(client_nonce);
    hasher.update(request_id.as_bytes());
    hasher.update(&(canonical_agent_id.len() as u64).to_le_bytes());
    hasher.update(canonical_agent_id.as_bytes());
    hasher.update(action_digest.as_bytes());
    hasher.update(&[u8::from(approved)]);
    Ok(*hasher.finalize().as_bytes())
}

fn build_response(
    status: StatusCode,
    approved: bool,
    request_id: Uuid,
    server_mac_key: &[u8; 32],
    client_nonce: Option<&[u8; 32]>,
    canonical_agent_id: &str,
    action: &ApprovalAction,
) -> Response {
    let response_mac = client_nonce
        .and_then(|nonce| {
            compute_response_mac(
                server_mac_key,
                nonce,
                request_id,
                canonical_agent_id,
                action,
                approved,
            )
            .ok()
        })
        .map(|mac| hex_encode(&mac))
        .unwrap_or_default();
    (
        status,
        Json(ApprovalIpcResponse {
            approved,
            request_id,
            response_mac,
        }),
    )
        .into_response()
}

struct PendingGuard {
    inner: Arc<BridgeInner>,
    request_id: Uuid,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.inner.pending.lock() {
            pending.entries.remove(&self.request_id);
        }
    }
}

/// Loopback HTTP server hosted by `ng-desktop` to receive live approval requests from `ng mcp serve --transport stdio`.
///
/// Binds strictly to `127.0.0.1:0`, derives separate one-way client-auth and server-MAC keys from
/// a 256-bit CSPRNG secret, retains only the BLAKE3 digest of the derived client-auth token plus
/// the server-MAC key, and writes `{ "addr", "token", "pid" }` atomically (`0o600` on Unix) to
/// `<state_dir>/desktop_approval.json`. Clients never send the raw `token` on the wire, preventing
/// a rogue process on a stale freed port from forging approval responses. Dropping or shutting down
/// the bridge fails closed on all pending requests and deletes the discovery file only if it still
/// matches this instance's `addr` and `pid`.
pub struct DesktopApprovalBridge {
    addr: SocketAddr,
    pid: u32,
    discovery_path: PathBuf,
    inner: Arc<BridgeInner>,
    task: Mutex<Option<JoinHandle<()>>>,
    cleaned_up: AtomicBool,
}

impl std::fmt::Debug for DesktopApprovalBridge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DesktopApprovalBridge")
            .field("addr", &self.addr)
            .field("pid", &self.pid)
            .field("discovery_path", &self.discovery_path)
            .finish()
    }
}

impl DesktopApprovalBridge {
    /// Start the loopback approval IPC bridge with [`DEFAULT_APPROVAL_TIMEOUT_SECS`].
    ///
    /// Must be called from within an active Tokio runtime context.
    pub fn start(state_dir: impl Into<PathBuf>) -> Result<Self, McpError> {
        Self::start_with_timeout(
            state_dir,
            Duration::from_secs(DEFAULT_APPROVAL_TIMEOUT_SECS),
        )
    }

    /// Start the loopback approval IPC bridge with a custom per-request approval timeout.
    ///
    /// Must be called from within an active Tokio runtime context.
    pub fn start_with_timeout(
        state_dir: impl Into<PathBuf>,
        approval_timeout: Duration,
    ) -> Result<Self, McpError> {
        let handle = Handle::try_current().map_err(|_| {
            McpError::Protocol(
                "DesktopApprovalBridge::start must be called inside a Tokio runtime".to_owned(),
            )
        })?;

        let std_listener = std::net::TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
        std_listener.set_nonblocking(true)?;
        let addr = std_listener.local_addr()?;

        let _runtime_guard = handle.enter();
        let listener = tokio::net::TcpListener::from_std(std_listener)?;

        let mut raw_token = Zeroizing::new([0u8; 32]);
        rand::rng().fill(&mut *raw_token);
        let client_auth_token = derive_client_auth_token(&raw_token);
        let expected_client_auth_hash = blake3::hash(client_auth_token.as_bytes());
        drop(client_auth_token);
        let server_mac_key = derive_server_mac_key(&raw_token);
        let descriptor_token = Zeroizing::new(hex_encode(&*raw_token));
        drop(raw_token);

        let (broadcaster, _) = broadcast::channel(BROADCAST_CAPACITY);
        let shutdown = Arc::new(Notify::new());
        let inner = Arc::new(BridgeInner {
            expected_client_auth_hash,
            server_mac_key,
            pending: Mutex::new(PendingState::default()),
            broadcaster,
            shutdown: Arc::clone(&shutdown),
            approval_timeout,
        });

        let app = Router::new()
            .route(APPROVAL_ENDPOINT_PATH, post(handle_approval_request))
            .layer(DefaultBodyLimit::max(MAX_APPROVAL_BODY_BYTES))
            .layer(middleware::from_fn_with_state(
                Arc::clone(&inner),
                approval_security_guard,
            ))
            .with_state(Arc::clone(&inner));

        let pid = std::process::id();
        let discovery_path = state_dir.into().join(DESKTOP_APPROVAL_FILE);
        let descriptor = DesktopApprovalDescriptor {
            addr: addr.to_string(),
            token: descriptor_token.as_str().to_owned(),
            pid,
        };
        let encoded = Zeroizing::new(serde_json::to_vec(&descriptor).map_err(|e| {
            McpError::Protocol(format!("failed to encode approval descriptor: {e}"))
        })?);
        drop(descriptor);
        drop(descriptor_token);
        write_file_atomic(&discovery_path, &encoded)?;

        let task = handle.spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    shutdown.notified().await;
                })
                .await;
        });

        Ok(Self {
            addr,
            pid,
            discovery_path,
            inner,
            task: Mutex::new(Some(task)),
            cleaned_up: AtomicBool::new(false),
        })
    }

    /// Return the bound loopback socket address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Subscribe to real-time notifications emitted whenever a new approval request arrives.
    pub fn subscribe(&self) -> broadcast::Receiver<PendingApprovalRequest> {
        self.inner.broadcaster.subscribe()
    }

    /// Return a deterministically sorted snapshot of all currently pending approval requests.
    pub fn list_pending(&self) -> Vec<PendingApprovalRequest> {
        let Ok(pending) = self.inner.pending.lock() else {
            return Vec::new();
        };
        let mut items: Vec<PendingApprovalRequest> = pending
            .entries
            .values()
            .map(|entry| entry.request.clone())
            .collect();
        items.sort_by_key(|item| (item.created_at_unix, item.request_id));
        items
    }

    /// Resolve a pending approval request, unblocking the awaiting MCP caller.
    pub fn respond(&self, request_id: Uuid, approved: bool) -> Result<(), McpError> {
        let entry = {
            let mut pending = self
                .inner
                .pending
                .lock()
                .map_err(|_| McpError::Protocol("approval bridge lock poisoned".to_owned()))?;
            pending.entries.remove(&request_id).ok_or_else(|| {
                McpError::Protocol(format!(
                    "unknown or already-resolved approval request {request_id}"
                ))
            })?
        };
        entry.responder.send(approved).map_err(|_| {
            McpError::Protocol(format!(
                "approval caller disconnected for request {request_id}"
            ))
        })
    }

    /// Stop the background server, fail closed on pending requests, and clean up the discovery file.
    pub fn shutdown(self) {
        self.teardown();
    }

    /// Idempotently stop the background server, fail closed on pending requests, and delete the
    /// discovery file without requiring unique ownership of `self`.
    pub fn teardown(&self) {
        if self.cleaned_up.swap(true, Ordering::AcqRel) {
            return;
        }

        let drained: Vec<PendingEntry> = if let Ok(mut pending) = self.inner.pending.lock() {
            pending.closed = true;
            pending.entries.drain().map(|(_, entry)| entry).collect()
        } else {
            Vec::new()
        };
        for entry in drained {
            let _ = entry.responder.send(false);
        }
        self.inner.shutdown.notify_waiters();
        if let Ok(mut guard) = self.task.lock() {
            if let Some(handle) = guard.take() {
                handle.abort();
            }
        }
        remove_discovery_if_owned(&self.discovery_path, self.addr, self.pid);
    }
}

impl Drop for DesktopApprovalBridge {
    fn drop(&mut self) {
        self.teardown();
    }
}

async fn approval_security_guard(
    State(inner): State<Arc<BridgeInner>>,
    req: Request,
    next: Next,
) -> Response {
    let headers = req.headers();
    if !validate_host_header(headers) || !validate_origin_header(headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !validate_bearer_header(headers, inner.expected_client_auth_hash) {
        return (StatusCode::UNAUTHORIZED, [(WWW_AUTHENTICATE, "Bearer")], "").into_response();
    }
    next.run(req).await
}

async fn handle_approval_request(
    State(inner): State<Arc<BridgeInner>>,
    Json(payload): Json<ApprovalIpcRequest>,
) -> Response {
    let Some(client_nonce) = decode_hex_32(&payload.client_nonce) else {
        return build_response(
            StatusCode::BAD_REQUEST,
            false,
            Uuid::nil(),
            &inner.server_mac_key,
            None,
            "",
            &payload.action,
        );
    };
    let Ok(agent_id) = normalize_agent_id(&payload.agent_id) else {
        return build_response(
            StatusCode::BAD_REQUEST,
            false,
            Uuid::nil(),
            &inner.server_mac_key,
            Some(&client_nonce),
            "",
            &payload.action,
        );
    };

    let request_id = Uuid::new_v4();
    let request = PendingApprovalRequest {
        request_id,
        agent_id: agent_id.clone(),
        action: payload.action.clone(),
        created_at_unix: Utc::now().timestamp(),
    };
    let (tx, rx) = oneshot::channel();

    {
        let Ok(mut pending) = inner.pending.lock() else {
            return build_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                false,
                request_id,
                &inner.server_mac_key,
                Some(&client_nonce),
                &agent_id,
                &payload.action,
            );
        };
        if pending.closed {
            return build_response(
                StatusCode::SERVICE_UNAVAILABLE,
                false,
                request_id,
                &inner.server_mac_key,
                Some(&client_nonce),
                &agent_id,
                &payload.action,
            );
        }
        if pending.entries.len() >= MAX_PENDING_APPROVALS {
            return build_response(
                StatusCode::TOO_MANY_REQUESTS,
                false,
                request_id,
                &inner.server_mac_key,
                Some(&client_nonce),
                &agent_id,
                &payload.action,
            );
        }
        pending.entries.insert(
            request_id,
            PendingEntry {
                request: request.clone(),
                responder: tx,
            },
        );
    }

    let _guard = PendingGuard {
        inner: Arc::clone(&inner),
        request_id,
    };
    let _ = inner.broadcaster.send(request);

    let approved = match tokio::time::timeout(inner.approval_timeout, rx).await {
        Ok(Ok(decision)) => decision,
        Ok(Err(_)) | Err(_) => false,
    };
    build_response(
        StatusCode::OK,
        approved,
        request_id,
        &inner.server_mac_key,
        Some(&client_nonce),
        &agent_id,
        &payload.action,
    )
}

fn remove_discovery_if_owned(path: &Path, expected_addr: SocketAddr, expected_pid: u32) {
    let Ok(bytes) = read_bounded_sync(path, MAX_DISCOVERY_FILE_BYTES) else {
        return;
    };
    let Ok(descriptor) = serde_json::from_slice::<DesktopApprovalDescriptor>(&bytes) else {
        return;
    };
    if descriptor.addr == expected_addr.to_string() && descriptor.pid == expected_pid {
        let _ = std::fs::remove_file(path);
    }
}

fn read_bounded_sync(path: &Path, limit: u64) -> Result<Zeroizing<Vec<u8>>, std::io::Error> {
    use std::io::Read as _;

    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.len() > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "discovery file invalid or exceeds size limit",
        ));
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(limit.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "discovery file exceeds size limit",
        ));
    }
    Ok(buf)
}

async fn read_bounded_async(path: &Path, limit: u64) -> Option<Zeroizing<Vec<u8>>> {
    let file = tokio::fs::File::open(path).await.ok()?;
    let meta = file.metadata().await.ok()?;
    if !meta.is_file() || meta.len() > limit {
        return None;
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(limit.saturating_add(1))
        .read_to_end(&mut buf)
        .await
        .ok()?;
    if buf.len() as u64 > limit {
        return None;
    }
    Some(buf)
}

/// Fail-closed [`HumanApprovalGate`] that forwards `WriteGuarded` approval prompts to a running
/// `ng-desktop` [`DesktopApprovalBridge`] over authenticated loopback HTTP.
#[derive(Clone, Debug)]
pub struct DesktopIpcApprovalGate {
    state_dir: PathBuf,
    agent_id: String,
    timeout: Duration,
}

impl DesktopIpcApprovalGate {
    /// Construct a gate using [`DEFAULT_APPROVAL_TIMEOUT_SECS`].
    pub fn new(state_dir: impl Into<PathBuf>, agent_id: impl Into<String>) -> Self {
        Self::with_timeout(
            state_dir,
            agent_id,
            Duration::from_secs(DEFAULT_APPROVAL_TIMEOUT_SECS),
        )
    }

    /// Construct a gate with a custom request timeout.
    pub fn with_timeout(
        state_dir: impl Into<PathBuf>,
        agent_id: impl Into<String>,
        timeout: Duration,
    ) -> Self {
        Self {
            state_dir: state_dir.into(),
            agent_id: agent_id.into(),
            timeout,
        }
    }

    async fn try_request_approval(&self, action: &ApprovalAction) -> Option<bool> {
        let discovery_path = self.state_dir.join(DESKTOP_APPROVAL_FILE);
        let raw = read_bounded_async(&discovery_path, MAX_DISCOVERY_FILE_BYTES).await?;
        let descriptor: DesktopApprovalDescriptor = serde_json::from_slice(&raw).ok()?;
        let addr: SocketAddr = descriptor.addr.parse().ok()?;
        if !addr.ip().is_loopback() || addr.port() == 0 {
            return None;
        }
        let raw_token = Zeroizing::new(decode_hex_32(&descriptor.token)?);
        let client_auth_token = derive_client_auth_token(&raw_token);
        let server_mac_key = derive_server_mac_key(&raw_token);
        drop(raw_token);

        let canonical_agent_id = normalize_agent_id(&self.agent_id).ok()?;
        let mut client_nonce = [0u8; 32];
        rand::rng().fill(&mut client_nonce);
        let client_nonce_hex = hex_encode(&client_nonce);

        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(RedirectPolicy::none())
            .connect_timeout(APPROVAL_CONNECT_TIMEOUT)
            .timeout(self.timeout)
            .build()
            .ok()?;

        let url = format!("http://{addr}{APPROVAL_ENDPOINT_PATH}");
        let mut response = client
            .post(url)
            .bearer_auth(client_auth_token.as_str())
            .json(&ApprovalIpcRequest {
                agent_id: canonical_agent_id.clone(),
                action: action.clone(),
                client_nonce: client_nonce_hex,
            })
            .send()
            .await
            .ok()?;

        if response.status() != reqwest::StatusCode::OK {
            return None;
        }

        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BODY_BYTES {
                return None;
            }
            body.extend_from_slice(&chunk);
        }

        let parsed: ApprovalIpcResponse = serde_json::from_slice(&body).ok()?;
        if parsed.request_id.is_nil() {
            return None;
        }
        let received_mac = decode_hex_32(&parsed.response_mac)?;
        let expected_mac = compute_response_mac(
            &server_mac_key,
            &client_nonce,
            parsed.request_id,
            &canonical_agent_id,
            action,
            parsed.approved,
        )
        .ok()?;
        // `blake3::Hash::eq` performs a constant-time 32-byte MAC comparison.
        if blake3::Hash::from(received_mac) != blake3::Hash::from(expected_mac) {
            return None;
        }
        Some(parsed.approved)
    }
}

#[async_trait]
impl HumanApprovalGate for DesktopIpcApprovalGate {
    async fn request_approval(&self, action: &ApprovalAction) -> Result<bool, CoreError> {
        Ok(self.try_request_approval(action).await.unwrap_or(false))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn closed_bridge_inner_immediately_returns_503_without_waiting() {
        let (broadcaster, _) = broadcast::channel(BROADCAST_CAPACITY);
        let server_mac_key = derive_server_mac_key(&[7u8; 32]);
        let inner = Arc::new(BridgeInner {
            expected_client_auth_hash: blake3::hash(b"unused"),
            server_mac_key,
            pending: Mutex::new(PendingState {
                closed: true,
                entries: HashMap::new(),
            }),
            broadcaster,
            shutdown: Arc::new(Notify::new()),
            approval_timeout: Duration::from_secs(DEFAULT_APPROVAL_TIMEOUT_SECS),
        });

        let nonce = [0x42u8; 32];
        let payload = ApprovalIpcRequest {
            agent_id: "claude-code".to_owned(),
            action: ApprovalAction::Push {
                repo_name: "netground-core".to_owned(),
                message: None,
            },
            client_nonce: hex_encode(&nonce),
        };

        let response = tokio::time::timeout(
            Duration::from_secs(1),
            handle_approval_request(State(Arc::clone(&inner)), Json(payload)),
        )
        .await
        .expect("closed bridge must not wait on approval_timeout");

        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), MAX_RESPONSE_BODY_BYTES)
            .await
            .unwrap();
        let parsed: ApprovalIpcResponse = serde_json::from_slice(&body).unwrap();
        assert!(!parsed.approved);
        assert!(!parsed.request_id.is_nil());
        assert_eq!(parsed.response_mac.len(), 64);
        assert!(inner.pending.lock().unwrap().entries.is_empty());
    }
}
