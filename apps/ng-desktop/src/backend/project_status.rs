use super::*;

#[derive(Debug, Serialize)]
pub struct ProjectStatus {
    #[serde(flatten)]
    pub worktree: RepoWorktreeStatus,
    pub sync_state: SyncState,
    pub branches: BTreeMap<String, String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SyncState {
    Empty,
    Pending,
    Shared,
    Incoming,
    Diverged,
    Blocked,
    Unknown,
}

// Missing objects (including history limited by policy) are not evidence of a fork.
fn contains(repo: &gix::Repository, tip: ObjectId, wanted: ObjectId) -> Option<bool> {
    let mut todo = vec![tip];
    let mut visited = HashSet::new();
    while let Some(id) = todo.pop() {
        if !visited.insert(id) {
            continue;
        }
        if id == wanted {
            return Some(true);
        }
        if visited.len() > 100_000 {
            return None;
        }
        let commit = repo.find_commit(id).ok()?;
        for parent in commit.decode().ok()?.parents() {
            if parent == wanted {
                return Some(true);
            }
            todo.push(parent);
        }
    }
    Some(false)
}

fn compare(path: &Path, tree: &RepoWorktreeStatus, tips: BTreeSet<String>) -> Option<SyncState> {
    let incoming = if is_status_dirty(tree) {
        SyncState::Blocked
    } else {
        SyncState::Incoming
    };
    let Some(local) = &tree.head_oid else {
        return Some(if tips.is_empty() {
            SyncState::Empty
        } else {
            incoming
        });
    };
    let repo = gix::open(path).ok()?;
    let head = ObjectId::from_hex(local.as_bytes()).ok()?;
    let mut exact = false;
    let mut behind = false;
    for tip in tips {
        let remote = ObjectId::from_hex(tip.as_bytes()).ok()?;
        if remote == head {
            exact = true;
            continue;
        }
        if contains(&repo, head, remote)? {
            continue;
        }
        if !contains(&repo, remote, head)? {
            return Some(SyncState::Diverged);
        }
        behind = true;
    }
    Some(if behind {
        incoming
    } else if exact {
        SyncState::Shared
    } else {
        SyncState::Pending
    })
}

fn local_branches(path: &Path) -> Result<BTreeMap<String, String>, VcsError> {
    let repo = gix::open(path).map_err(|e| VcsError::Git(e.to_string()))?;
    let refs = repo
        .references()
        .map_err(|e| VcsError::Git(e.to_string()))?;
    let mut branches = BTreeMap::new();
    for reference in refs
        .local_branches()
        .map_err(|e| VcsError::Git(e.to_string()))?
    {
        let mut reference = reference.map_err(|e| VcsError::Git(e.to_string()))?;
        let name = reference.name().as_bstr().to_string();
        if let Some(branch) = name.strip_prefix("refs/heads/") {
            if let Ok(commit) = reference.peel_to_commit() {
                branches.insert(branch.to_owned(), commit.id.to_string());
            }
        }
    }
    Ok(branches)
}

impl DesktopBackend {
    pub async fn switch_branch(
        &self,
        id: Uuid,
        current: &str,
        expected_head: &str,
        target: &str,
        expected_tip: Option<&str>,
    ) -> Result<(), DesktopBackendError> {
        let _guard = self.worktree_write.lock().await;
        self.require_conversation_access(id)?;
        let path = self.resolve_repo_path(id)?;
        let state = load_repo_state(&path)?;
        let me = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        if !state
            .current_epoch()?
            .member_role(&me)
            .is_some_and(Role::can_write)
        {
            return Err(DesktopBackendError::InvalidArgument(
                "write access required".into(),
            ));
        }
        let branches = local_branches(&path)?;
        if branches.get(current).map(String::as_str) != Some(expected_head)
            || branches.get(target).map(String::as_str) != expected_tip
            || branches
                .keys()
                .any(|k| k != target && k.to_lowercase() == target.to_lowercase())
        {
            return Err(DesktopBackendError::InvalidArgument(
                "branch already exists or has changed".into(),
            ));
        }
        ng_vcs::git_bridge::switch_local_branch(
            &path,
            current,
            expected_head,
            target,
            expected_tip,
        )?;
        Ok(())
    }

    pub async fn project_status(&self, id: Uuid) -> Result<ProjectStatus, DesktopBackendError> {
        let worktree = self.get_repo_status(id)?;
        let sync_state = self
            .compare_signed_heads(id, &worktree)
            .await
            .unwrap_or(SyncState::Unknown);
        Ok(ProjectStatus {
            worktree,
            sync_state,
            branches: local_branches(&self.resolve_repo_path(id)?).unwrap_or_default(),
        })
    }

    async fn compare_signed_heads(&self, id: Uuid, tree: &RepoWorktreeStatus) -> Option<SyncState> {
        self.require_conversation_access(id).ok()?;
        let path = self.resolve_repo_path(id).ok()?;
        let state = load_repo_state(&path).ok()?;
        let branch = format!("refs/heads/{}", tree.head_branch.as_ref()?);
        let mut tips = BTreeSet::new();
        if is_p2p(&path).ok()? {
            let client = self.p2p_client().await.ok()?;
            for (_, payload) in client.verified_heads(&path).await.ok()? {
                if let Some(tip) = payload.refs.get(&branch) {
                    tips.insert(tip.clone());
                }
            }
        } else if state.latest_manifest.is_some() {
            let payload = self.verify_latest_manifest_live(&state).ok()?;
            if let Some(tip) = payload.refs.get(&branch) {
                tips.insert(tip.clone());
            }
        } else if state.pin.manifest_seq > 0 {
            return None;
        }
        compare(&path, tree, tips)
    }
}
