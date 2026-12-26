//! Strict Signing Mode hook and `HumanApprovalGate` policy enforcement.

use async_trait::async_trait;
use ng_crypto::RepoPolicy;
use serde::{Deserialize, Serialize};

use crate::CoreError;

/// Human-facing summary of a guarded action awaiting explicit approval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalAction {
    Push {
        repo_name: String,
        message: Option<String>,
    },
    SaveLocal {
        repo_name: String,
    },
    SendPing {
        repo_name: String,
        preview: String,
    },
    RestoreBackup {
        repo_name: String,
    },
    CreateBackup {
        repo_name: String,
        label: Option<String>,
    },
    AdminEpochChange {
        repo_name: String,
        summary: String,
    },
}

/// Interactive or OS-presence approval hook invoked whenever `strict_human_presence == true`.
#[async_trait]
pub trait HumanApprovalGate: Send + Sync {
    async fn request_approval(&self, action: &ApprovalAction) -> Result<bool, CoreError>;
}

/// Approval gate that permits every action (for non-strict flows and tests).
#[derive(Clone, Copy, Debug, Default)]
pub struct AllowAllGate;

#[async_trait]
impl HumanApprovalGate for AllowAllGate {
    async fn request_approval(&self, _action: &ApprovalAction) -> Result<bool, CoreError> {
        Ok(true)
    }
}

/// Approval gate that denies every action (for testing Strict Mode blocking).
#[derive(Clone, Copy, Debug, Default)]
pub struct DenyAllGate;

#[async_trait]
impl HumanApprovalGate for DenyAllGate {
    async fn request_approval(&self, _action: &ApprovalAction) -> Result<bool, CoreError> {
        Ok(false)
    }
}

/// Require explicit approval before signing or network I/O when `policy.strict_human_presence` is set.
pub async fn enforce_strict_mode(
    policy: &RepoPolicy,
    gate: &dyn HumanApprovalGate,
    action: ApprovalAction,
) -> Result<(), CoreError> {
    if policy.strict_human_presence && !gate.request_approval(&action).await? {
        return Err(CoreError::ApprovalDenied);
    }
    Ok(())
}
