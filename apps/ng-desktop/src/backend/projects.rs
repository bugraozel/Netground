//! Local navigation preferences never change membership, keys or MCP grants.
use super::*;

#[derive(Clone, Default, Serialize, Deserialize)]
struct Preferences {
    favorite: bool,
    hidden: bool,
}

type Menu = BTreeMap<Uuid, Preferences>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectLink {
    pub repo_id: Uuid,
    pub repo_name: String,
    pub local_path: PathBuf,
    pub connected: bool,
    pub hidden: bool,
    pub favorite: bool,
}

impl DesktopBackend {
    fn menu(&self) -> Result<Menu, DesktopBackendError> {
        match std::fs::read(self.data_dir.join("project-menu.json")) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Menu::new()),
            Err(err) => Err(err.into()),
        }
    }

    pub(super) fn visible_entries(
        &self,
    ) -> Result<Vec<ng_core::RepoRegistryEntry>, DesktopBackendError> {
        let menu = self.menu()?;
        Ok(LocalStore::new(&self.data_dir)
            .list_repos()?
            .into_iter()
            .filter(|e| !menu.get(&e.repo_id).is_some_and(|p| p.hidden))
            .collect())
    }

    pub(super) fn project_links(&self) -> Result<Vec<ProjectLink>, DesktopBackendError> {
        let menu = self.menu()?;
        let mut links = Vec::new();
        for entry in LocalStore::new(&self.data_dir).list_repos()? {
            let pref = menu.get(&entry.repo_id).cloned().unwrap_or_default();
            let state = entry.verified_state().ok();
            links.push(ProjectLink {
                connected: state.is_some(),
                repo_id: entry.repo_id,
                repo_name: state.map(|s| s.repo_name).unwrap_or(entry.repo_name),
                local_path: entry.local_path,
                favorite: pref.favorite,
                hidden: pref.hidden,
            });
        }
        links.sort_by_key(|p| (p.hidden, !p.favorite));
        Ok(links)
    }

    fn tracked(&self, id: Uuid) -> Result<ng_core::RepoRegistryEntry, DesktopBackendError> {
        LocalStore::new(&self.data_dir)
            .list_repos()?
            .into_iter()
            .find(|e| e.repo_id == id)
            .ok_or(DesktopBackendError::RepoNotFound(id))
    }

    async fn update_menu(
        &self,
        id: Uuid,
        change: impl FnOnce(&mut Preferences),
    ) -> Result<(), DesktopBackendError> {
        let _guard = self.p2p.operations.lock().await;
        self.tracked(id)?;
        let mut menu = self.menu()?;
        change(menu.entry(id).or_default());
        let mut file = tempfile::NamedTempFile::new_in(&self.data_dir)?;
        serde_json::to_writer(&mut file, &menu)?;
        file.as_file().sync_all()?;
        file.persist(self.data_dir.join("project-menu.json"))
            .map_err(|e| e.error)?;
        Ok(())
    }

    pub async fn set_project_favorite(
        &self,
        id: Uuid,
        value: bool,
    ) -> Result<(), DesktopBackendError> {
        self.update_menu(id, |pref| pref.favorite = value).await
    }

    pub async fn set_project_hidden(
        &self,
        id: Uuid,
        value: bool,
    ) -> Result<(), DesktopBackendError> {
        self.update_menu(id, |pref| pref.hidden = value).await
    }

    pub fn project_folder(&self, id: Uuid) -> Result<PathBuf, DesktopBackendError> {
        let entry = self.tracked(id)?;
        entry.verified_state()?;
        Ok(entry.local_path)
    }

    pub async fn reconnect_project(
        &self,
        id: Uuid,
        path: &Path,
    ) -> Result<(), DesktopBackendError> {
        let _worktree = self.worktree_write.lock().await;
        let _guard = self.p2p.operations.lock().await;
        let mut entry = self.tracked(id)?;
        let invalid = || DesktopBackendError::InvalidArgument("project_folder_mismatch".into());
        // Reconnect only a missing checkout. Never replace a live one with an older copy.
        if entry.verified_state().is_ok()
            || !path.is_absolute()
            || !path.join(".git").is_dir()
            || !path.join(".netground").is_dir()
        {
            return Err(invalid());
        }
        entry.local_path = path.to_owned();
        let state = entry.verified_state().map_err(|_| invalid())?;
        let root = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?;
        let device = self
            .vault
            .load_device_identity()?
            .ok_or(CoreError::IdentityNotInitialized)?;
        if !state.current_epoch()?.members.iter().any(|m| {
            m.user_pubkey_hash == root.pubkey_hash()
                && m.devices.iter().any(|d| {
                    d.device_id == device.device_id
                        && &d.signing_vk == device.signing.verifying_key()
                })
        }) {
            return Err(invalid());
        }
        inspect_repo_status(path)?;
        LocalStore::new(&self.data_dir).register_repo(entry)?;
        Ok(())
    }
}
