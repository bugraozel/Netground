//! Testable pure-Rust backend services for the Netground Tauri 2 desktop application.

pub mod backend;

pub use backend::{
    BackupExportView, ChannelInfo, ChannelMessageView, CommitAndPushResult, CryptoProofView,
    DesktopBackend, DesktopBackendError, FetchView, IdentityOverview, McpConfigView,
    MemberVerificationView, PaletteItem, PullView, PushReceiptView, RepoPolicyView,
    RestoredRepoView, SnapshotView, WorkspaceItem, WorkspaceOverview, DEFAULT_CHANNELS,
};
