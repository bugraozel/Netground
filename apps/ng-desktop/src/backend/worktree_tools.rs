//! Read the pending changes and restore a local commit with a recovery ref.
use super::*;

#[derive(Debug, Serialize)]
pub struct AiChangeSummary {
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub deleted: Vec<String>,
    pub untracked: Vec<String>,
    pub added_lines: usize,
    pub removed_lines: usize,
}

#[derive(Debug, Serialize)]
pub struct TimeMachineResult {
    pub previous_head: Option<String>,
    pub new_head: String,
    pub updated_files: usize,
    pub removed_files: usize,
}

impl DesktopBackend {
    pub fn get_ai_change_summary(
        &self,
        repo_id: Uuid,
    ) -> Result<AiChangeSummary, DesktopBackendError> {
        let path = self.resolve_repo_path(repo_id)?;
        let status = inspect_repo_status(&path)?;
        let diff = compute_repo_diff(&path, None, None)?;
        let mut added_lines = 0;
        let mut removed_lines = 0;
        let mut in_hunk = false;
        for line in diff.lines() {
            if line.starts_with("diff --git ") {
                in_hunk = false;
            } else if line.starts_with("@@ ") {
                in_hunk = true;
            } else if in_hunk && line.starts_with('+') {
                added_lines += 1;
            } else if in_hunk && line.starts_with('-') {
                removed_lines += 1;
            }
        }
        Ok(AiChangeSummary {
            added: status.added,
            modified: status.modified,
            deleted: status.deleted,
            untracked: status.untracked,
            added_lines,
            removed_lines,
        })
    }

    pub async fn restore_time_machine_commit(
        &self,
        repo_id: Uuid,
        commit_oid: &str,
    ) -> Result<TimeMachineResult, DesktopBackendError> {
        let _worktree = self.worktree_write.lock().await;
        let path = self.resolve_repo_path(repo_id)?;
        let oid = ObjectId::from_hex(commit_oid.as_bytes()).map_err(|_| {
            DesktopBackendError::InvalidArgument("expected a full commit ID".into())
        })?;
        tokio::task::spawn_blocking(move || {
            let outcome = ng_vcs::restore_worktree_to_commit(&path, &oid.to_string(), true)?;
            Ok(TimeMachineResult {
                previous_head: outcome.previous_head,
                new_head: outcome.new_head,
                updated_files: outcome.updated_files,
                removed_files: outcome.removed_files,
            })
        })
        .await?
    }
}
