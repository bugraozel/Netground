use crate::{Hash, P2pError, P2pResult};
use std::collections::HashMap;
use uuid::Uuid;

#[derive(Debug, Clone)]
pub enum PinningPolicy {
    Allowlist(HashMap<Uuid, Option<Hash>>),
    OpenWithQuota {
        max_repos: u64,
        max_repo_bytes: u64,
        max_total_bytes: u64,
    },
}

impl Default for PinningPolicy {
    fn default() -> Self {
        Self::Allowlist(HashMap::new())
    }
}

impl PinningPolicy {
    pub fn open_with_quota() -> Self {
        Self::OpenWithQuota {
            max_repos: 64,
            max_repo_bytes: 256 << 20,
            max_total_bytes: 2 << 30,
        }
    }

    /// Restore quota aligned with [`ng_core::backup::COLD_BACKUP_V2_LIMIT`] so any valid
    /// `.ngbak` v2 archive up to the format cap can be restored without hitting `Quota`.
    pub fn for_v2_restore() -> Self {
        let max_repo_bytes = ng_core::backup::COLD_BACKUP_V2_LIMIT as u64;
        Self::OpenWithQuota {
            max_repos: 64,
            max_repo_bytes,
            max_total_bytes: (2 << 30).max(max_repo_bytes),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct LocalPolicyGate(PinningPolicy);

impl LocalPolicyGate {
    pub(crate) fn allowed_pin(&self, id: Uuid) -> P2pResult<Option<Hash>> {
        match &self.0 {
            PinningPolicy::Allowlist(pins) => pins.get(&id).copied().ok_or(P2pError::Denied),
            PinningPolicy::OpenWithQuota { .. } => Ok(None),
        }
    }
    pub fn new(policy: PinningPolicy) -> Self {
        Self(policy)
    }

    /// Pass None for repo_bytes only when adding a new repository.
    /// The caller holds its write transaction until admission and storage finish.
    pub fn check(
        &self,
        repo_id: Uuid,
        epoch0_hash: Hash,
        repo_count: u64,
        repo_bytes: Option<u64>,
        total_bytes: u64,
        added_bytes: u64,
    ) -> P2pResult<()> {
        match &self.0 {
            PinningPolicy::Allowlist(pins) => {
                let pin = pins.get(&repo_id).ok_or(P2pError::Denied)?;
                if pin.is_some_and(|hash| hash != epoch0_hash) {
                    return Err(P2pError::Denied);
                }
            }
            PinningPolicy::OpenWithQuota {
                max_repos,
                max_repo_bytes,
                max_total_bytes,
            } => {
                if repo_count
                    .checked_add(u64::from(repo_bytes.is_none()))
                    .is_none_or(|n| n > *max_repos)
                    || repo_bytes
                        .unwrap_or_default()
                        .checked_add(added_bytes)
                        .is_none_or(|n| n > *max_repo_bytes)
                    || total_bytes
                        .checked_add(added_bytes)
                        .is_none_or(|n| n > *max_total_bytes)
                {
                    return Err(P2pError::Quota);
                }
            }
        }
        Ok(())
    }
}
