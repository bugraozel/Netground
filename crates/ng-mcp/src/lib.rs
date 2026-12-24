//! Local-only, policy-gated MCP server primitives for Netground.

use ng_core::CoreError;
use ng_vcs::VcsError;
use thiserror::Error;

pub mod audit;
pub mod policy;
pub mod router;

pub use audit::{
    derive_audit_key, AuditDecision, AuditEntry, EncryptedAuditLog, AUDIT_KEY_DOMAIN,
    AUDIT_LOG_FILE_NAME,
};
pub use policy::{
    AgentPolicy, AgentTier, McpPolicyStore, RepoGrant, RequiredTier, POLICY_FILE_NAME,
};
pub use router::{McpResourceDescriptor, McpResourceTemplate, McpRouter, McpToolDescriptor};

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
