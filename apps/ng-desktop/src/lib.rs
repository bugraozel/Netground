//! Testable pure-Rust backend services for the Netground Tauri 2 desktop application.

pub mod ai_assistant;
pub mod backend;
pub mod mcp_installer;
pub mod tauri_commands;
pub mod templates;

pub use ai_assistant::{
    AiAssistant, AiContextFileSummary, AiContextPreview, AiEndpointConfig, AiProviderKind,
    AiResponse, AiTaskMode, MAX_AI_CONTEXT_BYTES, MAX_AI_PROMPT_BYTES, MAX_AI_RESPONSE_BYTES,
};
pub use backend::{
    read_server_config, BackupExportView, ChannelInfo, ChannelMessageView, CommitAndPushResult,
    CryptoProofView, DesktopBackend, DesktopBackendError, FetchView, IdentityOverview,
    McpConfigView, MemberVerificationView, PaletteItem, PullView, PushReceiptView, RepoPolicyView,
    RestoredRepoView, SnapshotView, WorkspaceItem, WorkspaceOverview, DEFAULT_CHANNELS,
};
pub use tauri_commands::{AppState, RepoPolicyPatchInput};

/// Alias for [`DesktopBackendError`] shared across desktop backend and AI assistant modules.
pub type DesktopError = DesktopBackendError;
