//! Authorized WebSocket notification hub emitting lightweight zero-knowledge [`RepoSignal`]s.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use ng_sync::{RepoSignal, SignalKind};
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use uuid::Uuid;

use crate::auth::{self, AuthenticatedUser};
use crate::{ApiError, AppState};

const CHANNEL_CAPACITY: usize = 256;

/// Per-repository broadcast hub for lightweight JSON notifications.
#[derive(Clone, Default)]
pub struct SignalHub {
    channels: Arc<Mutex<HashMap<Uuid, broadcast::Sender<RepoSignal>>>>,
}

impl SignalHub {
    /// Construct an empty signal hub.
    pub fn new() -> Self {
        Self::default()
    }

    /// Subscribe to notifications for `repo_id`.
    pub fn subscribe(&self, repo_id: Uuid) -> broadcast::Receiver<RepoSignal> {
        let mut map = self.channels.lock().expect("signal hub mutex poisoned");
        map.entry(repo_id)
            .or_insert_with(|| broadcast::channel(CHANNEL_CAPACITY).0)
            .subscribe()
    }

    /// Broadcast a [`RepoSignal`] to active listeners on `signal.repo_id`.
    pub fn publish(&self, signal: RepoSignal) {
        let sender = {
            let map = self.channels.lock().expect("signal hub mutex poisoned");
            map.get(&signal.repo_id).cloned()
        };
        if let Some(tx) = sender {
            let _ = tx.send(signal);
        }
    }

    fn maybe_prune(&self, repo_id: Uuid) {
        let mut map = self.channels.lock().expect("signal hub mutex poisoned");
        if let Some(tx) = map.get(&repo_id) {
            if tx.receiver_count() == 0 {
                map.remove(&repo_id);
            }
        }
    }

    #[cfg(test)]
    fn channel_count(&self) -> usize {
        self.channels
            .lock()
            .expect("signal hub mutex poisoned")
            .len()
    }
}

/// Authenticate bearer token and verify active membership BEFORE upgrading to WebSocket.
pub async fn ws_handler(
    State(state): State<AppState>,
    Path(repo_id): Path<Uuid>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let user = match auth::authenticate_headers(&state.db, &headers).await {
        Ok(u) => u,
        Err(err) => return err.into_response(),
    };

    // Subscribe before the final membership check so an EpochUpdated eviction between check and
    // socket start cannot be missed.
    let rx = state.signals.subscribe(repo_id);

    if let Err(err) = ensure_active_member(&state, repo_id, &user).await {
        drop(rx);
        state.signals.maybe_prune(repo_id);
        return err.into_response();
    }

    ws.on_upgrade(move |socket| handle_socket(socket, state, repo_id, rx, user))
}

async fn ensure_active_member(
    state: &AppState,
    repo_id: Uuid,
    user: &AuthenticatedUser,
) -> Result<(), ApiError> {
    let access = state
        .db
        .load_repo_access(repo_id, &user.pubkey_hash)
        .await?
        .ok_or(ApiError::NotFound)?;
    if access.role.is_none() {
        return Err(ApiError::Forbidden(
            "not an active repository member".into(),
        ));
    }
    let Some(member) = access
        .latest_epoch
        .members
        .iter()
        .find(|m| m.user_pubkey_hash == user.pubkey_hash)
    else {
        return Err(ApiError::Forbidden(
            "not an active repository member".into(),
        ));
    };
    if !auth::user_key_matches_member(user, member) {
        return Err(ApiError::Forbidden(
            "registered key does not match repository member".into(),
        ));
    }
    Ok(())
}

async fn handle_socket(
    socket: WebSocket,
    state: AppState,
    repo_id: Uuid,
    mut rx: broadcast::Receiver<RepoSignal>,
    user: AuthenticatedUser,
) {
    let (mut sender, mut receiver) = socket.split();

    loop {
        tokio::select! {
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(_)) => continue,
                }
            }
            item = rx.recv() => {
                match item {
                    Ok(signal) => {
                        if signal.kind == SignalKind::EpochUpdated
                            && ensure_active_member(&state, repo_id, &user).await.is_err()
                        {
                            let _ = sender.send(Message::Close(None)).await;
                            break;
                        }
                        let Ok(text) = serde_json::to_string(&signal) else {
                            break;
                        };
                        if sender.send(Message::Text(text.into())).await.is_err() {
                            break;
                        }
                    }
                    Err(RecvError::Lagged(_)) => {
                        if ensure_active_member(&state, repo_id, &user).await.is_err() {
                            let _ = sender.send(Message::Close(None)).await;
                            break;
                        }
                    }
                    Err(RecvError::Closed) => break,
                }
            }
        }
    }

    drop(rx);
    state.signals.maybe_prune(repo_id);
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::routing::get;
    use axum::Router;
    use ng_crypto::{create_initial_epoch, DeviceIdentity, RepoPolicy, UserRootIdentity};
    use ng_sync::{HttpWsTransport, SyncError, ROUTE_WS_REPO};
    use tempfile::TempDir;
    use tokio::net::TcpListener;

    use super::*;
    use crate::blobs::BlobStore;
    use crate::db::Database;

    #[tokio::test]
    async fn rejected_ws_upgrade_does_not_leak_signal_hub_channels() {
        let tmp = TempDir::new().unwrap();
        let db = Database::connect("sqlite::memory:").await.unwrap();
        let signals = SignalHub::new();
        let state = AppState {
            db: db.clone(),
            blobs: BlobStore::new(tmp.path().to_path_buf()),
            signals: signals.clone(),
            registration_invite_code: Arc::new(None),
        };

        let alice = UserRootIdentity::generate();
        let alice_dev = DeviceIdentity::generate();
        let outsider = UserRootIdentity::generate();
        let repo_id = Uuid::new_v4();
        let (e0, _, _) =
            create_initial_epoch(repo_id, &alice, &alice_dev, RepoPolicy::default()).unwrap();
        let e0_bytes = postcard::to_stdvec(&e0).unwrap();
        db.create_repo(&e0, &e0_bytes, 0).await.unwrap();

        let outsider_vk = postcard::to_stdvec(outsider.signing.verifying_key()).unwrap();
        db.register_identity(&outsider.pubkey_hash(), &outsider_vk, 0)
            .await
            .unwrap();
        let token = "outsider-token".to_string();
        let token_hash = *blake3::hash(token.as_bytes()).as_bytes();
        db.store_session(
            &token_hash,
            &outsider.pubkey_hash(),
            crate::now_unix() + 60,
            crate::now_unix(),
        )
        .await
        .unwrap();

        let router = Router::new()
            .route(ROUTE_WS_REPO, get(ws_handler))
            .with_state(state);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let client = HttpWsTransport::new(format!("http://{addr}"));
        client.set_token(token).await;

        assert_eq!(
            client.subscribe_repo_signals(repo_id).await.unwrap_err(),
            SyncError::Forbidden
        );
        assert_eq!(signals.channel_count(), 0);

        // Non-existent repo (404) must also leave zero entries.
        assert_eq!(
            client
                .subscribe_repo_signals(Uuid::new_v4())
                .await
                .unwrap_err(),
            SyncError::NotFound
        );
        assert_eq!(signals.channel_count(), 0);

        handle.abort();
    }
}
