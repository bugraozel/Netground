//! Local-only, policy-gated MCP server primitives for Netground.

use ng_core::CoreError;
use ng_vcs::VcsError;
use thiserror::Error;

pub mod approval_ipc;
pub mod audit;
pub mod client_config;
pub mod policy;
pub mod protocol;
pub mod router;
pub mod transport_http;
pub mod transport_stdio;

pub use approval_ipc::{
    DesktopApprovalBridge, DesktopIpcApprovalGate, PendingApprovalRequest,
    DEFAULT_APPROVAL_TIMEOUT_SECS, DESKTOP_APPROVAL_FILE,
};
pub use audit::{
    derive_audit_key, AuditDecision, AuditEntry, EncryptedAuditLog, AUDIT_KEY_DOMAIN,
    AUDIT_LOG_FILE_NAME,
};
pub use client_config::{
    generate_client_config, merge_json_mcp_config, GeneratedClientConfig, McpClientKind,
    DEFAULT_MCP_SERVER_NAME,
};
pub use policy::{
    normalize_agent_id, AgentPolicy, AgentTier, McpPolicyStore, RepoGrant, RequiredTier,
    POLICY_FILE_NAME,
};
pub use protocol::{
    handle_jsonrpc_message, MAX_JSONRPC_FRAME_BYTES, MCP_PROTOCOL_VERSION, MCP_VERSION,
};
pub use router::{McpResourceDescriptor, McpResourceTemplate, McpRouter, McpToolDescriptor};
pub use transport_http::{
    bind_http_mcp_server, build_http_mcp_router, HttpMcpConfig, RunningHttpMcp,
};
pub use transport_stdio::serve_stdio;

/// Errors returned by `ng-mcp` policy, audit, router, and transport operations.
#[derive(Debug, Error)]
pub enum McpError {
    #[error("access denied: {0}")]
    AccessDenied(String),
    #[error("human approval denied")]
    ApprovalDenied,
    #[error("invalid policy: {0}")]
    InvalidPolicy(String),
    #[error("audit integrity failed: {0}")]
    AuditIntegrityFailed(String),
    #[error("protocol error: {0}")]
    Protocol(String),
    #[error("repository not found: {0}")]
    RepoNotFound(String),
    #[error("core error: {0}")]
    Core(#[from] CoreError),
    #[error("vcs error: {0}")]
    Vcs(#[from] VcsError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
