//! Thin `#[tauri::command]` IPC adapters delegating strictly to [`DesktopBackend`],
//! [`AiAssistant`], and [`DesktopApprovalBridge`].
//!
//! Every command name and parameter matches `apps/ng-desktop/ui/src/bridge.js` 1:1
//! (Tauri 2 maps frontend camelCase keys to Rust `snake_case` parameter names).
//! Heavy CPU/crypto, git, and disk operations are offloaded via `spawn_blocking`
//! so the UI/WebView thread is never stalled. Raw secrets are never logged or
//! returned, and bad inputs produce clean `Err(String)` values.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use ng_core::{LocalStore, RepoPolicyPatch};
use ng_crypto::{CodeHistoryPolicy, RepoPolicy, Role, SocialHistoryPolicy};
use ng_mcp::{
    AgentPolicy, AgentTier, AuditEntry, DesktopApprovalBridge, McpClientKind,
    PendingApprovalRequest,
};
use ng_social::ReviewStatus;
use ng_vcs::{CommitSummary, FileContentView, TreeFileEntry};
use serde::Deserialize;
use tauri::async_runtime::JoinHandle;
use tauri::State;
use tokio::sync::watch;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::ai_assistant::{
    AiAssistant, AiContextPreview, AiEndpointConfig, AiResponse, AiTaskMode,
};
use crate::backend::{
    BackupExportView, ChannelInfo, ChannelMessageView, CommitAndPushResult, CryptoProofView,
    DesktopBackend, FetchView, IdentityOverview, McpConfigView, MemberProfileExchange,
    MemberVerificationView, PaletteItem, ProjectStatus, PullView, RepoPolicyView, RestoredRepoView,
    SnapshotView, WorkspaceItem, WorkspaceOverview,
};

const DEFAULT_COMMIT_HISTORY_LIMIT: usize = 50;

/// Tauri-managed application state hosting the backend service, live approval bridge,
/// and background-task shutdown coordination.
pub struct AppState {
    backend: Mutex<Option<Arc<DesktopBackend>>>,
    approval_bridge: Mutex<Option<Arc<DesktopApprovalBridge>>>,
    background_tasks: Mutex<Vec<JoinHandle<()>>>,
    shutdown_tx: watch::Sender<bool>,
}

impl AppState {
    /// Construct managed application state for `backend` and `approval_bridge`.
    pub fn new(
        backend: Arc<DesktopBackend>,
        approval_bridge: Arc<DesktopApprovalBridge>,
        shutdown_tx: watch::Sender<bool>,
    ) -> Self {
        Self {
            backend: Mutex::new(Some(backend)),
            approval_bridge: Mutex::new(Some(approval_bridge)),
            background_tasks: Mutex::new(Vec::new()),
            shutdown_tx,
        }
    }

    /// Track a background task handle so it is aborted promptly during [`Self::shutdown`].
    pub fn register_background_task(&self, handle: JoinHandle<()>) {
        if let Ok(mut tasks) = self.background_tasks.lock() {
            tasks.push(handle);
        } else {
            handle.abort();
        }
    }

    /// Signal background tasks to stop, release backend references, and tear down
    /// [`DesktopApprovalBridge`] deterministically so `<data_dir>/desktop_approval.json`
    /// is deleted immediately and any waiting MCP caller fails closed — even if another
    /// `Arc<DesktopBackend>` clone is still alive.
    ///
    /// Safe to invoke more than once.
    pub fn shutdown(&self) {
        if let Some(backend) = self.begin_shutdown() {
            tauri::async_runtime::spawn(async move {
                let _ = backend.shutdown_p2p().await;
            });
        }
    }

    pub async fn shutdown_async(&self) {
        if let Some(backend) = self.begin_shutdown() {
            let _ = backend.shutdown_p2p().await;
        }
    }

    fn begin_shutdown(&self) -> Option<Arc<DesktopBackend>> {
        self.shutdown_tx.send_replace(true);

        if let Ok(mut tasks) = self.background_tasks.lock() {
            for handle in tasks.drain(..) {
                handle.abort();
            }
        }

        let backend = self.backend.lock().ok().and_then(|mut guard| guard.take());

        let maybe_bridge = self
            .approval_bridge
            .lock()
            .ok()
            .and_then(|mut guard| guard.take());
        if let Some(bridge) = maybe_bridge {
            bridge.teardown();
        }
        backend
    }

    fn backend(&self) -> Result<Arc<DesktopBackend>, String> {
        self.backend
            .lock()
            .map_err(|_| "application state lock poisoned".to_owned())?
            .clone()
            .ok_or_else(|| "application is shutting down".to_owned())
    }

    fn approval_bridge(&self) -> Result<Arc<DesktopApprovalBridge>, String> {
        self.approval_bridge
            .lock()
            .map_err(|_| "approval bridge lock poisoned".to_owned())?
            .clone()
            .ok_or_else(|| "approval bridge is unavailable".to_owned())
    }
}

/// Serializable adapter for [`ng_core::RepoPolicyPatch`] matching the desktop UI payload.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
pub struct RepoPolicyPatchInput {
    pub social_history: Option<SocialHistoryPolicy>,
    pub code_history: Option<CodeHistoryPolicy>,
    pub strict_human_presence: Option<bool>,
}

impl From<RepoPolicyPatchInput> for RepoPolicyPatch {
    fn from(input: RepoPolicyPatchInput) -> Self {
        Self {
            social_history: input.social_history,
            code_history: input.code_history,
            strict_human_presence: input.strict_human_presence,
        }
    }
}

fn err_str(err: impl std::fmt::Display) -> String {
    err.to_string()
}

fn validate_non_empty_path(raw: String, label: &str) -> Result<PathBuf, String> {
    if raw.trim().is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    Ok(PathBuf::from(raw))
}

async fn run_blocking<F, T>(f: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| format!("task join error: {e}"))?
}

async fn run_blocking_async<Fut, F, T>(f: F) -> Result<T, String>
where
    F: FnOnce() -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<T, String>> + Send + 'static,
    T: Send + 'static,
{
    let handle = tokio::runtime::Handle::current();
    run_blocking(move || handle.block_on(f())).await
}

fn resolve_tracked_repo_for_ai(
    data_dir: &Path,
    repo_id: Uuid,
) -> Result<(PathBuf, String), String> {
    let entries = LocalStore::new(data_dir).list_repos().map_err(err_str)?;
    let entry = entries
        .into_iter()
        .find(|e| e.repo_id == repo_id)
        .ok_or_else(|| format!("repository not tracked: {repo_id}"))?;
    let repo_name = entry.verified_state().map_err(err_str)?.repo_name;
    Ok((entry.local_path, repo_name))
}

// --- Overview & Identity ---

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProjectAction {
    Rename,
    Favorite,
    Unfavorite,
    Hide,
    Restore,
    Reconnect,
    Folder,
}

#[tauri::command]
pub async fn project_menu_action(
    window: tauri::Window,
    state: State<'_, AppState>,
    repo_id: Uuid,
    action: ProjectAction,
    expected: Option<String>,
    name: Option<String>,
) -> Result<bool, String> {
    let backend = state.backend()?;
    match action {
        ProjectAction::Rename => backend
            .rename_project(
                repo_id,
                expected.as_deref().ok_or("project_name_changed")?,
                name.as_deref().ok_or("project_name_invalid")?,
            )
            .await
            .map_err(err_str)?,
        ProjectAction::Favorite | ProjectAction::Unfavorite => backend
            .set_project_favorite(repo_id, matches!(action, ProjectAction::Favorite))
            .await
            .map_err(err_str)?,
        ProjectAction::Hide | ProjectAction::Restore => backend
            .set_project_hidden(repo_id, matches!(action, ProjectAction::Hide))
            .await
            .map_err(err_str)?,
        ProjectAction::Reconnect => {
            let Some(path) = pick_folder_dialog(window).await? else {
                return Ok(false);
            };
            backend
                .reconnect_project(repo_id, &path)
                .await
                .map_err(err_str)?;
        }
        ProjectAction::Folder => {
            run_blocking(move || {
                let path = backend.project_folder(repo_id).map_err(err_str)?;
                #[cfg(target_os = "windows")]
                let program = "explorer.exe";
                #[cfg(target_os = "macos")]
                let program = "open";
                #[cfg(not(any(target_os = "windows", target_os = "macos")))]
                let program = "xdg-open";
                std::process::Command::new(program)
                    .arg(std::path::absolute(path).map_err(err_str)?)
                    .spawn()
                    .map_err(err_str)?;
                Ok(())
            })
            .await?;
        }
    }
    Ok(true)
}

#[tauri::command]
pub async fn get_overview(state: State<'_, AppState>) -> Result<WorkspaceOverview, String> {
    let backend = state.backend()?;
    backend.get_overview().await.map_err(err_str)
}

#[tauri::command]
pub fn set_server_url(state: State<'_, AppState>, server_url: String) -> Result<String, String> {
    let backend = state.backend()?;
    backend.set_server_url(&server_url).map_err(err_str)
}

#[tauri::command]
pub async fn init_identity(
    state: State<'_, AppState>,
    server_url: String,
    invite_code: Option<String>,
) -> Result<IdentityOverview, String> {
    let backend = state.backend()?;
    backend
        .init_identity(&server_url, invite_code.as_deref())
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn export_invite_bundle(
    state: State<'_, AppState>,
    out_path: Option<String>,
) -> Result<String, String> {
    let backend = state.backend()?;
    run_blocking(move || {
        let dest = match out_path.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(Path::new(raw)),
            _ => None,
        };
        backend.export_invite_bundle(dest).map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn export_recovery_kit(
    state: State<'_, AppState>,
    passphrase: String,
    out_path: String,
) -> Result<PathBuf, String> {
    let passphrase = Zeroizing::new(passphrase);
    let dest = validate_non_empty_path(out_path, "out_path")?;
    let backend = state.backend()?;
    run_blocking(move || {
        backend
            .export_recovery_kit(passphrase.as_str(), &dest)
            .map_err(err_str)
    })
    .await
}

// --- Repos & VCS ---

#[tauri::command]
pub async fn init_repo(
    state: State<'_, AppState>,
    path: String,
    repo_name: String,
    policy: RepoPolicy,
) -> Result<WorkspaceItem, String> {
    let repo_path = validate_non_empty_path(path, "path")?;
    let backend = state.backend()?;
    backend
        .init_repo(&repo_path, &repo_name, policy)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn clone_repo(
    state: State<'_, AppState>,
    repo_id: Uuid,
    dest_path: String,
) -> Result<PullView, String> {
    let dest = validate_non_empty_path(dest_path, "dest_path")?;
    let backend = state.backend()?;
    backend.clone_repo(repo_id, &dest).await.map_err(err_str)
}

#[tauri::command]
pub async fn list_repo_files(
    state: State<'_, AppState>,
    repo_id: Uuid,
    rev: Option<String>,
) -> Result<Vec<TreeFileEntry>, String> {
    let backend = state.backend()?;
    run_blocking(move || {
        backend
            .list_repo_files(repo_id, rev.as_deref())
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn read_repo_file(
    state: State<'_, AppState>,
    repo_id: Uuid,
    rel_path: String,
    rev: Option<String>,
) -> Result<FileContentView, String> {
    let backend = state.backend()?;
    run_blocking(move || {
        backend
            .read_repo_file(repo_id, &rel_path, rev.as_deref())
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn get_repo_status(
    state: State<'_, AppState>,
    repo_id: Uuid,
) -> Result<ProjectStatus, String> {
    let backend = state.backend()?;
    run_blocking_async(
        move || async move { backend.project_status(repo_id).await.map_err(err_str) },
    )
    .await
}

#[tauri::command]
pub async fn list_work(
    state: State<'_, AppState>,
    repo_id: Uuid,
) -> Result<Vec<crate::backend::WorkCard>, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move { backend.list_work(repo_id).await.map_err(err_str) })
        .await
}

#[tauri::command]
pub async fn change_work(
    state: State<'_, AppState>,
    repo_id: Uuid,
    change: crate::backend::WorkChange,
) -> Result<u64, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend.change_work(repo_id, change).await.map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn switch_branch(
    state: State<'_, AppState>,
    repo_id: Uuid,
    current: String,
    expected_head: String,
    target: String,
    expected_tip: Option<String>,
) -> Result<(), String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .switch_branch(
                repo_id,
                &current,
                &expected_head,
                &target,
                expected_tip.as_deref(),
            )
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn get_repo_diff(
    state: State<'_, AppState>,
    repo_id: Uuid,
    base_rev: Option<String>,
    target_rev: Option<String>,
) -> Result<String, String> {
    let backend = state.backend()?;
    run_blocking(move || {
        backend
            .get_repo_diff(repo_id, base_rev.as_deref(), target_rev.as_deref())
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn get_commit_diff(
    state: State<'_, AppState>,
    repo_id: Uuid,
    commit_oid: String,
) -> Result<String, String> {
    let backend = state.backend()?;
    run_blocking(move || {
        backend
            .get_commit_diff(repo_id, &commit_oid)
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn get_commit_history(
    state: State<'_, AppState>,
    repo_id: Uuid,
    rev: Option<String>,
    limit: Option<usize>,
) -> Result<Vec<CommitSummary>, String> {
    let backend = state.backend()?;
    run_blocking(move || {
        backend
            .get_commit_history(
                repo_id,
                rev.as_deref(),
                limit.unwrap_or(DEFAULT_COMMIT_HISTORY_LIMIT),
            )
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn get_crypto_proof(
    state: State<'_, AppState>,
    repo_id: Uuid,
    commit_oid: Option<String>,
) -> Result<CryptoProofView, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .get_crypto_proof_for_repo(repo_id, commit_oid.as_deref())
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn commit_and_push(
    state: State<'_, AppState>,
    repo_id: Uuid,
    commit_message: String,
    author_name: String,
    author_email: String,
    paths: Option<Vec<String>>,
    ping_message: Option<String>,
) -> Result<CommitAndPushResult, String> {
    let backend = state.backend()?;
    backend
        .commit_and_push(
            repo_id,
            &commit_message,
            &author_name,
            &author_email,
            paths.as_deref(),
            ping_message,
        )
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn save_project_changes(
    state: State<'_, AppState>,
    repo_id: Uuid,
    message: String,
    author_name: String,
    author_email: String,
) -> Result<String, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .save_project_changes(repo_id, &message, &author_name, &author_email)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn publish_saved_changes(
    state: State<'_, AppState>,
    repo_id: Uuid,
    expected_head: String,
    ping_message: Option<String>,
) -> Result<CommitAndPushResult, String> {
    let backend = state.backend()?;
    backend
        .publish_saved_changes(repo_id, &expected_head, ping_message)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn fetch_repo(state: State<'_, AppState>, repo_id: Uuid) -> Result<FetchView, String> {
    let backend = state.backend()?;
    backend.fetch_repo(repo_id).await.map_err(err_str)
}

#[tauri::command]
pub async fn pull_repo(
    state: State<'_, AppState>,
    repo_id: Uuid,
    remote_ref: Option<String>,
) -> Result<PullView, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .pull_repo_ref(repo_id, remote_ref.as_deref())
            .await
            .map_err(err_str)
    })
    .await
}

// --- Encrypted Channels & Chat-Code Bridge ---

#[tauri::command]
pub async fn save_conversation(
    state: State<'_, AppState>,
    repo_id: Uuid,
    channel: String,
    value: crate::backend::Conversation,
) -> Result<(), String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .save_conversation(repo_id, &channel, value)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn list_channels(
    state: State<'_, AppState>,
    repo_id: Uuid,
) -> Result<Vec<ChannelInfo>, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move { backend.list_channels(repo_id).await.map_err(err_str) })
        .await
}

#[tauri::command]
pub async fn update_chat_channel(
    state: State<'_, AppState>,
    repo_id: Uuid,
    channel: Option<String>,
    name: Option<String>,
    archive: bool,
    restore: Option<bool>,
    details: Option<crate::backend::ChannelDetails>,
) -> Result<ChannelInfo, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        if let Some(details) = details {
            let Some(name) = name
                .as_deref()
                .filter(|_| !archive && restore != Some(true))
            else {
                return Err("Geçersiz kanal işlemi.".into());
            };
            return backend
                .edit_channel_details(repo_id, channel.as_deref(), name, details)
                .await
                .map_err(err_str);
        }
        if restore == Some(true) {
            let Some(id) = channel.as_deref().filter(|_| !archive && name.is_none()) else {
                return Err("Geçersiz kanal işlemi.".into());
            };
            return backend
                .restore_chat_channel(repo_id, id)
                .await
                .map_err(err_str);
        }
        backend
            .update_chat_channel(repo_id, channel.as_deref(), name.as_deref(), archive)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn read_channel_messages(
    state: State<'_, AppState>,
    repo_id: Uuid,
    channel_filter: Option<String>,
) -> Result<Vec<ChannelMessageView>, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .read_channel_messages(repo_id, channel_filter.as_deref())
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn set_chat_message_hidden(
    state: State<'_, AppState>,
    repo_id: Uuid,
    message_id: String,
    hidden: bool,
) -> Result<(), String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .set_chat_message_hidden(repo_id, &message_id, hidden)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn set_message_mark(
    state: State<'_, AppState>,
    repo_id: Uuid,
    channel: String,
    target: String,
    kind: String,
    enabled: bool,
) -> Result<u64, String> {
    state
        .backend()?
        .set_message_mark(repo_id, &channel, &target, &kind, enabled)
        .await
        .map_err(err_str)
}

#[derive(serde::Deserialize)]
pub struct MessageRevision {
    target: String,
    generation: u64,
    retract: bool,
}

#[tauri::command]
pub async fn send_channel_message(
    state: State<'_, AppState>,
    repo_id: Uuid,
    channel: String,
    message: String,
    reply_to: Option<String>,
    revision: Option<MessageRevision>,
    mentions: Option<Vec<String>>,
) -> Result<u64, String> {
    let backend = state.backend()?;
    if let Some(change) = revision {
        if reply_to.is_some() {
            return Err("Invalid action".into());
        }
        return backend
            .revise_message(
                repo_id,
                &channel,
                &change.target,
                change.generation,
                (!change.retract).then_some(message.as_str()),
            )
            .await
            .map_err(err_str);
    }
    backend
        .post_message(
            repo_id,
            &channel,
            &message,
            reply_to.as_deref(),
            mentions.as_deref().unwrap_or_default(),
        )
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn send_commit_ping(
    state: State<'_, AppState>,
    repo_id: Uuid,
    message: String,
    commit_oid: Option<String>,
) -> Result<u64, String> {
    let backend = state.backend()?;
    backend
        .send_commit_ping(repo_id, &message, commit_oid)
        .await
        .map_err(err_str)
}

#[allow(clippy::too_many_arguments)]
#[tauri::command]
pub async fn send_review_comment(
    state: State<'_, AppState>,
    repo_id: Uuid,
    commit_oid: String,
    file_path: String,
    start_line: u32,
    end_line: u32,
    body: String,
    status: ReviewStatus,
) -> Result<u64, String> {
    let backend = state.backend()?;
    backend
        .send_review_comment(
            repo_id, commit_oid, file_path, start_line, end_line, body, status,
        )
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn list_repo_members(
    state: State<'_, AppState>,
    repo_id: Uuid,
) -> Result<Vec<MemberVerificationView>, String> {
    let backend = state.backend()?;
    run_blocking(move || backend.list_repo_members(repo_id).map_err(err_str)).await
}

#[tauri::command]
pub async fn save_member_profile_draft(
    state: State<'_, AppState>,
    repo_id: Uuid,
    display_name: String,
    requested_username: String,
) -> Result<ng_core::store::MemberProfileDraft, String> {
    let backend = state.backend()?;
    run_blocking(move || {
        backend
            .save_member_profile_draft(repo_id, &display_name, &requested_username)
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn exchange_member_profile(
    state: State<'_, AppState>,
    repo_id: Uuid,
    exchange: MemberProfileExchange,
) -> Result<Option<String>, String> {
    let backend = state.backend()?;
    run_blocking(move || {
        backend
            .exchange_member_profile(repo_id, exchange)
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn search_palette(
    state: State<'_, AppState>,
    query: String,
) -> Result<Vec<PaletteItem>, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move { backend.search_palette(&query).await.map_err(err_str) })
        .await
}

// --- Backup & Security ---

#[tauri::command]
pub async fn list_snapshots(
    state: State<'_, AppState>,
    repo_id: Uuid,
) -> Result<Vec<SnapshotView>, String> {
    let backend = state.backend()?;
    backend.list_snapshots(repo_id).await.map_err(err_str)
}

#[tauri::command]
pub async fn create_snapshot(
    state: State<'_, AppState>,
    repo_id: Uuid,
    label: String,
) -> Result<SnapshotView, String> {
    let backend = state.backend()?;
    backend
        .create_snapshot(repo_id, &label)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn export_cold_backup(
    state: State<'_, AppState>,
    repo_id: Uuid,
    out_file: String,
) -> Result<BackupExportView, String> {
    let dest = validate_non_empty_path(out_file, "out_file")?;
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .export_cold_backup(repo_id, &dest)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn restore_cold_backup(
    state: State<'_, AppState>,
    backup_file: String,
    recovery_kit_path: String,
    passphrase: String,
    dest_dir: String,
) -> Result<RestoredRepoView, String> {
    let passphrase = Zeroizing::new(passphrase);
    let backup = validate_non_empty_path(backup_file, "backup_file")?;
    let kit = validate_non_empty_path(recovery_kit_path, "recovery_kit_path")?;
    let dest = validate_non_empty_path(dest_dir, "dest_dir")?;
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .restore_cold_backup(&backup, &kit, passphrase.as_str(), &dest)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn update_repo_policy(
    state: State<'_, AppState>,
    repo_id: Uuid,
    patch: RepoPolicyPatchInput,
) -> Result<RepoPolicyView, String> {
    let backend = state.backend()?;
    backend
        .update_repo_policy(repo_id, patch.into())
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn invite_member(
    state: State<'_, AppState>,
    repo_id: Uuid,
    invite_json: String,
    role: Role,
) -> Result<u64, String> {
    let backend = state.backend()?;
    backend
        .invite_member(repo_id, &invite_json, role)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn create_invite_grant(
    state: State<'_, AppState>,
    repo_id: Uuid,
    role: Role,
    ttl_hours: u32,
    max_uses: u32,
    audience_invite_json: Option<String>,
    note: Option<String>,
) -> Result<crate::backend::InviteGrantView, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .create_invite_grant(
                repo_id,
                role,
                ttl_hours,
                max_uses,
                audience_invite_json.as_deref(),
                note.as_deref(),
            )
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn list_invite_grants(
    state: State<'_, AppState>,
    repo_id: Uuid,
) -> Result<crate::backend::InviteOverviewView, String> {
    let backend = state.backend()?;
    run_blocking_async(
        move || async move { backend.list_invite_grants(repo_id).await.map_err(err_str) },
    )
    .await
}

#[tauri::command]
pub async fn revoke_invite_grant(
    state: State<'_, AppState>,
    repo_id: Uuid,
    invite_id: Uuid,
    reason: String,
) -> Result<u64, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .revoke_invite_grant(repo_id, invite_id, &reason)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn admit_member_with_invite(
    state: State<'_, AppState>,
    repo_id: Uuid,
    invite_id: Uuid,
    member_invite_json: String,
) -> Result<u64, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .admit_member_with_invite(repo_id, invite_id, &member_invite_json)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn list_task_labels(
    state: State<'_, AppState>,
    repo_id: Uuid,
) -> Result<Vec<crate::backend::TaskLabelView>, String> {
    let backend = state.backend()?;
    run_blocking_async(
        move || async move { backend.list_task_labels(repo_id).await.map_err(err_str) },
    )
    .await
}

#[tauri::command]
pub async fn update_task_labels(
    state: State<'_, AppState>,
    repo_id: Uuid,
    change: ng_social::TaskLabelChange,
) -> Result<(), String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .update_task_labels(repo_id, change)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub fn leave_request(
    state: State<'_, AppState>,
    repo_id: Uuid,
    expected: u64,
) -> Result<String, String> {
    state
        .backend()?
        .leave_request(repo_id, expected)
        .map_err(err_str)
}

#[tauri::command]
pub async fn accept_leave(
    state: State<'_, AppState>,
    repo_id: Uuid,
    target: String,
    request: String,
) -> Result<u64, String> {
    state
        .backend()?
        .accept_leave(repo_id, &target, &request)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn transfer_admin(
    state: State<'_, AppState>,
    repo_id: Uuid,
    target: String,
    expected: u64,
) -> Result<u64, String> {
    state
        .backend()?
        .transfer_admin(repo_id, &target, expected)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn set_member_role(
    state: State<'_, AppState>,
    repo_id: Uuid,
    pubkey_hash_hex: String,
    role: Role,
) -> Result<u64, String> {
    let backend = state.backend()?;
    backend
        .set_member_role(repo_id, &pubkey_hash_hex, role)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn revoke_member(
    state: State<'_, AppState>,
    repo_id: Uuid,
    pubkey_hash_hex: String,
) -> Result<u64, String> {
    let backend = state.backend()?;
    backend
        .revoke_member(repo_id, &pubkey_hash_hex)
        .await
        .map_err(err_str)
}

// --- MCP & Live Approvals ---

#[tauri::command]
pub async fn get_mcp_config(
    state: State<'_, AppState>,
    client: McpClientKind,
    ng_binary_path: Option<String>,
) -> Result<McpConfigView, String> {
    let backend = state.backend()?;
    run_blocking(move || {
        let bin = match ng_binary_path.as_deref() {
            Some(raw) if !raw.trim().is_empty() => Some(Path::new(raw)),
            _ => None,
        };
        Ok(backend.get_mcp_config(client, bin))
    })
    .await
}

#[tauri::command]
pub async fn list_mcp_grants(
    state: State<'_, AppState>,
    agent_id: Option<String>,
) -> Result<Vec<AgentPolicy>, String> {
    let backend = state.backend()?;
    run_blocking(move || {
        backend
            .list_mcp_grants(agent_id.as_deref())
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn set_mcp_grant(
    state: State<'_, AppState>,
    agent_id: String,
    repo_id: Uuid,
    tier: AgentTier,
) -> Result<(), String> {
    let backend = state.backend()?;
    run_blocking(move || {
        backend
            .set_mcp_grant(&agent_id, repo_id, tier)
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn revoke_mcp_grant(
    state: State<'_, AppState>,
    agent_id: String,
    repo_id: Uuid,
) -> Result<bool, String> {
    let backend = state.backend()?;
    run_blocking(move || {
        backend
            .revoke_mcp_grant(&agent_id, repo_id)
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn read_mcp_audit(state: State<'_, AppState>) -> Result<Vec<AuditEntry>, String> {
    let backend = state.backend()?;
    run_blocking(move || backend.read_mcp_audit().map_err(err_str)).await
}

#[tauri::command]
pub fn list_pending_approvals(
    state: State<'_, AppState>,
) -> Result<Vec<PendingApprovalRequest>, String> {
    let bridge = state.approval_bridge()?;
    Ok(bridge.list_pending())
}

#[tauri::command]
pub fn resolve_approval(
    state: State<'_, AppState>,
    request_id: Uuid,
    approved: bool,
) -> Result<(), String> {
    let bridge = state.approval_bridge()?;
    bridge.respond(request_id, approved).map_err(err_str)
}

// --- AI Review & Drafting Assistant ---

#[tauri::command]
pub async fn ai_build_context_preview(
    state: State<'_, AppState>,
    repo_id: Uuid,
    selected_paths: Vec<String>,
    include_diff: bool,
) -> Result<AiContextPreview, String> {
    let backend = state.backend()?;
    let data_dir = backend.data_dir().to_path_buf();
    drop(backend);
    run_blocking(move || {
        let (repo_path, repo_name) = resolve_tracked_repo_for_ai(&data_dir, repo_id)?;
        AiAssistant::build_context_preview(&repo_path, &repo_name, &selected_paths, include_diff)
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn ai_run_assistant(
    state: State<'_, AppState>,
    config: AiEndpointConfig,
    repo_id: Uuid,
    selected_paths: Vec<String>,
    include_diff: bool,
    mode: AiTaskMode,
    prompt: String,
) -> Result<AiResponse, String> {
    let backend = state.backend()?;
    let data_dir = backend.data_dir().to_path_buf();
    drop(backend);
    let (repo_path, repo_name) =
        run_blocking(move || resolve_tracked_repo_for_ai(&data_dir, repo_id)).await?;
    AiAssistant::run_assistant(
        &config,
        &repo_path,
        &repo_name,
        &selected_paths,
        include_diff,
        mode,
        &prompt,
    )
    .await
    .map_err(err_str)
}

#[tauri::command]
pub async fn init_identity_p2p(state: State<'_, AppState>) -> Result<IdentityOverview, String> {
    let backend = state.backend()?;
    backend.init_identity_p2p().await.map_err(err_str)
}

#[tauri::command]
pub async fn init_repo_p2p(
    state: State<'_, AppState>,
    path: String,
    repo_name: String,
    policy: RepoPolicy,
) -> Result<WorkspaceItem, String> {
    let path = validate_non_empty_path(path, "path")?;
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .init_repo_p2p(&path, &repo_name, policy)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn clone_repo_p2p(
    state: State<'_, AppState>,
    ticket: String,
    dest_path: String,
) -> Result<WorkspaceItem, String> {
    let path = validate_non_empty_path(dest_path, "dest_path")?;
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .clone_repo_p2p(&ticket, &path)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn get_p2p_status(
    state: State<'_, AppState>,
    repo_id: Uuid,
) -> Result<crate::backend::DesktopP2pStatus, String> {
    let backend = state.backend()?;
    run_blocking_async(
        move || async move { backend.get_p2p_status(repo_id).await.map_err(err_str) },
    )
    .await
}

#[tauri::command]
pub async fn get_repo_p2p_ticket(
    state: State<'_, AppState>,
    repo_id: Uuid,
    peer_node_id: Option<String>,
) -> Result<String, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .get_repo_p2p_ticket(repo_id, peer_node_id.as_deref())
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn add_p2p_peer(
    state: State<'_, AppState>,
    repo_id: Uuid,
    ticket: String,
) -> Result<crate::backend::DesktopP2pStatus, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .add_p2p_peer(repo_id, &ticket)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn remove_p2p_peer(
    state: State<'_, AppState>,
    repo_id: Uuid,
    node_id: String,
) -> Result<crate::backend::DesktopP2pStatus, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .remove_p2p_peer(repo_id, &node_id)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn sync_p2p_repo(state: State<'_, AppState>, repo_id: Uuid) -> Result<FetchView, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move { backend.sync_p2p_repo(repo_id).await.map_err(err_str) })
        .await
}

#[tauri::command]
pub async fn list_p2p_equivocations(
    state: State<'_, AppState>,
    repo_id: Uuid,
) -> Result<Vec<crate::backend::DesktopEquivocation>, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .list_p2p_equivocations(repo_id)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn pick_folder_dialog(window: tauri::Window) -> Result<Option<PathBuf>, String> {
    Ok(rfd::AsyncFileDialog::new()
        .set_parent(&window)
        .pick_folder()
        .await
        .map(|folder| folder.path().to_owned()))
}

#[tauri::command]
pub async fn create_project_from_template(
    path: String,
    template: crate::templates::StarterTemplate,
) -> Result<PathBuf, String> {
    let path = validate_non_empty_path(path, "path")?;
    run_blocking(move || {
        crate::templates::create_project_from_template(&path, template).map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn preview_mcp_config(
    client: McpClientKind,
) -> Result<crate::mcp_installer::McpConfigPreview, String> {
    run_blocking(move || crate::mcp_installer::preview_mcp_config(client).map_err(err_str)).await
}

#[tauri::command]
pub async fn detect_and_install_mcp_client(
    state: State<'_, AppState>,
    client: McpClientKind,
    ng_binary_path: Option<String>,
    repo_id: Option<Uuid>,
    reviewed_path: String,
) -> Result<crate::mcp_installer::McpInstallResult, String> {
    let backend = state.backend()?;
    if !backend.supports_stdio_mcp(repo_id).map_err(err_str)? {
        return Err("AI istemci bağlantısı için bir Sunucu profili gerekir. Cihazlar arası projeler şu anda desteklenmiyor.".into());
    }
    let binary = ng_binary_path
        .as_deref()
        .filter(|raw| !raw.trim().is_empty())
        .map(Path::new);
    crate::mcp_installer::detect_and_install_mcp_client(
        client,
        binary,
        backend.data_dir(),
        Path::new(&reviewed_path),
    )
    .await
    .map_err(err_str)
}

#[tauri::command]
pub async fn disconnect_mcp_client(
    state: State<'_, AppState>,
    client: McpClientKind,
    ng_binary_path: Option<String>,
    reviewed_path: String,
) -> Result<std::path::PathBuf, String> {
    let backend = state.backend()?;
    run_blocking(move || {
        crate::mcp_installer::disconnect_mcp_client(
            client,
            ng_binary_path.as_deref().map(Path::new),
            backend.data_dir(),
            Path::new(&reviewed_path),
        )
        .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn restore_time_machine_commit(
    state: State<'_, AppState>,
    repo_id: Uuid,
    commit_oid: String,
) -> Result<crate::backend::TimeMachineResult, String> {
    let backend = state.backend()?;
    backend
        .restore_time_machine_commit(repo_id, &commit_oid)
        .await
        .map_err(err_str)
}

#[tauri::command]
pub async fn get_ai_change_summary(
    state: State<'_, AppState>,
    repo_id: Uuid,
) -> Result<crate::backend::AiChangeSummary, String> {
    let backend = state.backend()?;
    run_blocking(move || backend.get_ai_change_summary(repo_id).map_err(err_str)).await
}

#[tauri::command]
pub async fn create_private_channel(
    state: State<'_, AppState>,
    repo_id: Uuid,
    title: String,
    topic: String,
    member_hashes: Vec<String>,
    history_policy: Option<String>,
) -> Result<crate::backend::PrivateChannelView, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .create_private_channel(
                repo_id,
                &title,
                &topic,
                &member_hashes,
                history_policy.as_deref(),
            )
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn update_private_channel_members(
    state: State<'_, AppState>,
    repo_id: Uuid,
    channel_id: String,
    member_hashes: Vec<String>,
    title: Option<String>,
    topic: Option<String>,
) -> Result<crate::backend::PrivateChannelView, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .update_private_channel_members(
                repo_id,
                &channel_id,
                &member_hashes,
                title.as_deref(),
                topic.as_deref(),
            )
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn list_private_channels(
    state: State<'_, AppState>,
    repo_id: Uuid,
) -> Result<Vec<crate::backend::PrivateChannelView>, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .list_private_channels(repo_id)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn pick_attachment_file_dialog(window: tauri::Window) -> Result<Option<PathBuf>, String> {
    Ok(rfd::AsyncFileDialog::new()
        .set_parent(&window)
        .pick_file()
        .await
        .map(|file| file.path().to_owned()))
}

#[tauri::command]
pub async fn send_attachment(
    state: State<'_, AppState>,
    repo_id: Uuid,
    channel: String,
    file_path: String,
    caption: String,
) -> Result<crate::backend::AttachmentSendResult, String> {
    let path = validate_non_empty_path(file_path, "file_path")?;
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .send_attachment(repo_id, &channel, &path, &caption)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn get_attachment_preview(
    state: State<'_, AppState>,
    repo_id: Uuid,
    attachment_id: Uuid,
) -> Result<crate::backend::AttachmentPreviewView, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .get_attachment_preview(repo_id, attachment_id)
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn save_attachment(
    window: tauri::Window,
    state: State<'_, AppState>,
    repo_id: Uuid,
    attachment_id: Uuid,
    dest_path: Option<String>,
) -> Result<Option<crate::backend::SavedAttachmentView>, String> {
    let backend = state.backend()?;
    let (target, allow_overwrite) = match dest_path {
        Some(raw) if !raw.trim().is_empty() => (validate_non_empty_path(raw, "dest_path")?, false),
        _ => {
            let suggested = backend
                .attachment_display_name(repo_id, attachment_id)
                .await
                .map_err(err_str)?;
            let Some(chosen) = rfd::AsyncFileDialog::new()
                .set_parent(&window)
                .set_file_name(&suggested)
                .save_file()
                .await
            else {
                return Ok(None);
            };
            (chosen.path().to_owned(), true)
        }
    };
    run_blocking_async(move || async move {
        backend
            .save_attachment(repo_id, attachment_id, &target, allow_overwrite)
            .await
            .map(Some)
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn set_profile_avatar(
    state: State<'_, AppState>,
    repo_id: Uuid,
    file_path: Option<String>,
) -> Result<Option<crate::backend::MemberAvatarView>, String> {
    let parsed_path = match file_path {
        Some(raw) if !raw.trim().is_empty() => Some(validate_non_empty_path(raw, "file_path")?),
        _ => None,
    };
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend
            .set_profile_avatar(repo_id, parsed_path.as_deref())
            .await
            .map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn list_member_avatars(
    state: State<'_, AppState>,
    repo_id: Uuid,
) -> Result<Vec<crate::backend::MemberAvatarView>, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend.list_member_avatars(repo_id).await.map_err(err_str)
    })
    .await
}

#[tauri::command]
pub async fn list_member_activity(
    state: State<'_, AppState>,
    repo_id: Uuid,
) -> Result<Vec<crate::backend::MemberActivityView>, String> {
    let backend = state.backend()?;
    run_blocking_async(move || async move {
        backend.list_member_activity(repo_id).await.map_err(err_str)
    })
    .await
}
