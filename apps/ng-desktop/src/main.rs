#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Executable entrypoint for Netground's native Tauri 2 desktop application.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ng_core::{HumanApprovalGate, LocalStore, OsKeyringVault, SecretVault};
use ng_desktop::{tauri_commands, AppState, DesktopBackend};
use ng_mcp::{DesktopApprovalBridge, DesktopIpcApprovalGate};
use ng_sync::{HttpWsTransport, SyncError, SyncTransport as _};
use tauri::{AppHandle, Emitter as _, Manager as _, RunEvent};
use tokio::sync::{broadcast::error::RecvError, watch, Mutex as AsyncMutex};
use tokio::time::MissedTickBehavior;
use uuid::Uuid;

const CONFIG_FILE_NAME: &str = "config.json";
const EVENT_APPROVAL_REQUESTED: &str = "netground://approval-requested";
const EVENT_REPO_SIGNAL: &str = "netground://repo-signal";
const WS_SUPERVISOR_POLL_INTERVAL: Duration = Duration::from_secs(5);
const WS_INITIAL_BACKOFF: Duration = Duration::from_secs(2);
const WS_MAX_BACKOFF: Duration = Duration::from_secs(60);

struct SharedWsClient {
    transport: Arc<HttpWsTransport>,
    auth_lock: AsyncMutex<()>,
    auth_generation: AtomicU64,
}

impl SharedWsClient {
    fn new(server_url: &str) -> Self {
        Self {
            transport: Arc::new(HttpWsTransport::new(server_url)),
            auth_lock: AsyncMutex::new(()),
            auth_generation: AtomicU64::new(0),
        }
    }

    async fn authenticate_once(
        &self,
        expected_gen: u64,
        vault: &Arc<dyn SecretVault>,
    ) -> Result<(), SyncError> {
        let _guard = self.auth_lock.lock().await;
        if self.auth_generation.load(Ordering::Acquire) != expected_gen {
            return Ok(());
        }
        let root_public = vault
            .load_root_public()
            .map_err(|_| SyncError::Unauthorized)?
            .ok_or(SyncError::Unauthorized)?;
        let device = vault
            .load_device_identity()
            .map_err(|_| SyncError::Unauthorized)?
            .ok_or(SyncError::Unauthorized)?;
        self.transport
            .authenticate(root_public.pubkey_hash(), &device.signing)
            .await?;
        self.auth_generation.fetch_add(1, Ordering::Release);
        Ok(())
    }
}

fn default_data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("NG_DATA_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(local_app_data).join("netground");
    }
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("netground");
    }
    if let Some(user_profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        return PathBuf::from(user_profile).join(".netground");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".netground");
    }
    PathBuf::from(".netground")
}

fn read_configured_server_url(data_dir: &Path) -> Option<String> {
    let bytes = std::fs::read(data_dir.join(CONFIG_FILE_NAME)).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let raw = value
        .get("server_url")
        .and_then(serde_json::Value::as_str)?
        .trim()
        .trim_end_matches('/');
    let rest = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))?;
    if rest.is_empty() {
        return None;
    }
    Some(raw.to_owned())
}

fn emit_pending_approvals(app_handle: &AppHandle, bridge: &DesktopApprovalBridge) {
    for pending in bridge.list_pending() {
        let _ = app_handle.emit(EVENT_APPROVAL_REQUESTED, &pending);
    }
}

async fn run_approval_forwarder(
    app_handle: AppHandle,
    bridge: Arc<DesktopApprovalBridge>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    // Subscribe BEFORE snapshotting pending items so nothing arriving between the two is missed.
    let mut rx = bridge.subscribe();
    emit_pending_approvals(&app_handle, &bridge);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            item = rx.recv() => {
                match item {
                    Ok(request) => {
                        let _ = app_handle.emit(EVENT_APPROVAL_REQUESTED, &request);
                    }
                    Err(RecvError::Lagged(_)) => {
                        emit_pending_approvals(&app_handle, &bridge);
                    }
                    Err(RecvError::Closed) => break,
                }
            }
        }
    }
}

async fn run_repo_ws_worker(
    app_handle: AppHandle,
    repo_id: Uuid,
    client: Arc<SharedWsClient>,
    vault: Arc<dyn SecretVault>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut backoff = WS_INITIAL_BACKOFF;

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let gen_before = client.auth_generation.load(Ordering::Acquire);
        let sub_result = match client.transport.subscribe_repo_signals(repo_id).await {
            Err(SyncError::Unauthorized) => {
                if client.authenticate_once(gen_before, &vault).await.is_ok() {
                    client.transport.subscribe_repo_signals(repo_id).await
                } else {
                    Err(SyncError::Unauthorized)
                }
            }
            other => other,
        };

        if let Ok(mut signal_rx) = sub_result {
            let connected_at = Instant::now();
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            return;
                        }
                    }
                    maybe_signal = signal_rx.recv() => {
                        match maybe_signal {
                            Some(signal) => {
                                let _ = app_handle.emit(EVENT_REPO_SIGNAL, &signal);
                            }
                            None => break,
                        }
                    }
                }
            }
            if connected_at.elapsed() >= WS_INITIAL_BACKOFF {
                backoff = WS_INITIAL_BACKOFF;
            }
        }

        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = tokio::time::sleep(backoff) => {
                backoff = backoff.saturating_mul(2).min(WS_MAX_BACKOFF);
            }
        }
    }
}

struct WorkerMap(HashMap<Uuid, tauri::async_runtime::JoinHandle<()>>);

impl WorkerMap {
    fn new() -> Self {
        Self(HashMap::new())
    }

    fn abort_all(&mut self) {
        for (_, handle) in self.0.drain() {
            handle.abort();
        }
    }
}

impl Drop for WorkerMap {
    fn drop(&mut self) {
        self.abort_all();
    }
}

async fn run_ws_signal_supervisor(
    app_handle: AppHandle,
    data_dir: PathBuf,
    vault: Arc<dyn SecretVault>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let mut active_url: Option<String> = None;
    let mut shared_client: Option<Arc<SharedWsClient>> = None;
    let mut workers = WorkerMap::new();

    let mut ticker = tokio::time::interval(WS_SUPERVISOR_POLL_INTERVAL);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Skip);

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let configured_url = read_configured_server_url(&data_dir);
                let Some(server_url) = configured_url else {
                    workers.abort_all();
                    active_url = None;
                    shared_client = None;
                    continue;
                };

                if active_url.as_deref() != Some(server_url.as_str()) {
                    workers.abort_all();
                    active_url = Some(server_url.clone());
                    shared_client = Some(Arc::new(SharedWsClient::new(&server_url)));
                }

                let Some(client) = shared_client.as_ref() else {
                    continue;
                };

                let tracked_ids: HashSet<Uuid> = LocalStore::new(&data_dir)
                    .list_repos()
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|entry| entry.local_path.join(".netground").join("repo.bin").exists())
                    .map(|entry| entry.repo_id)
                    .collect();

                workers.0.retain(|repo_id, handle| {
                    if tracked_ids.contains(repo_id) {
                        true
                    } else {
                        handle.abort();
                        false
                    }
                });

                for repo_id in tracked_ids {
                    if workers.0.contains_key(&repo_id) {
                        continue;
                    }
                    let worker_handle = tauri::async_runtime::spawn(run_repo_ws_worker(
                        app_handle.clone(),
                        repo_id,
                        Arc::clone(client),
                        Arc::clone(&vault),
                        shutdown_rx.clone(),
                    ));
                    workers.0.insert(repo_id, worker_handle);
                }
            }
        }
    }

    workers.abort_all();
}

fn main() {
    let app = tauri::Builder::default()
        .setup(|app| {
            let data_dir = default_data_dir();
            std::fs::create_dir_all(&data_dir)?;

            let vault: Arc<dyn SecretVault> = Arc::new(OsKeyringVault::default());
            let approval_gate: Arc<dyn HumanApprovalGate> =
                Arc::new(DesktopIpcApprovalGate::new(&data_dir, "ng-desktop"));

            let bridge = Arc::new(tauri::async_runtime::block_on(async {
                DesktopApprovalBridge::start(&data_dir)
            })?);

            let backend = Arc::new(
                DesktopBackend::new(&data_dir, Arc::clone(&vault), approval_gate)
                    .with_approval_bridge(Arc::clone(&bridge)),
            );

            let (shutdown_tx, shutdown_rx) = watch::channel(false);
            let state = AppState::new(backend, Arc::clone(&bridge), shutdown_tx);

            let forwarder_handle = tauri::async_runtime::spawn(run_approval_forwarder(
                app.handle().clone(),
                bridge,
                shutdown_rx.clone(),
            ));
            state.register_background_task(forwarder_handle);

            let ws_supervisor_handle = tauri::async_runtime::spawn(run_ws_signal_supervisor(
                app.handle().clone(),
                data_dir,
                vault,
                shutdown_rx,
            ));
            state.register_background_task(ws_supervisor_handle);

            app.manage(state);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            tauri_commands::get_overview,
            tauri_commands::set_server_url,
            tauri_commands::init_identity,
            tauri_commands::export_invite_bundle,
            tauri_commands::export_recovery_kit,
            tauri_commands::init_repo,
            tauri_commands::clone_repo,
            tauri_commands::list_repo_files,
            tauri_commands::read_repo_file,
            tauri_commands::get_repo_status,
            tauri_commands::get_repo_diff,
            tauri_commands::get_commit_diff,
            tauri_commands::get_commit_history,
            tauri_commands::get_crypto_proof,
            tauri_commands::commit_and_push,
            tauri_commands::fetch_repo,
            tauri_commands::pull_repo,
            tauri_commands::list_channels,
            tauri_commands::read_channel_messages,
            tauri_commands::send_channel_message,
            tauri_commands::send_commit_ping,
            tauri_commands::send_review_comment,
            tauri_commands::list_repo_members,
            tauri_commands::search_palette,
            tauri_commands::list_snapshots,
            tauri_commands::create_snapshot,
            tauri_commands::export_cold_backup,
            tauri_commands::restore_cold_backup,
            tauri_commands::update_repo_policy,
            tauri_commands::invite_member,
            tauri_commands::revoke_member,
            tauri_commands::get_mcp_config,
            tauri_commands::list_mcp_grants,
            tauri_commands::set_mcp_grant,
            tauri_commands::revoke_mcp_grant,
            tauri_commands::read_mcp_audit,
            tauri_commands::list_pending_approvals,
            tauri_commands::resolve_approval,
            tauri_commands::ai_build_context_preview,
            tauri_commands::ai_run_assistant,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Netground desktop application");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            if let Some(state) = app_handle.try_state::<AppState>() {
                state.shutdown();
            }
        }
    });
}
