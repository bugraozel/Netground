//! Local public identity metadata, repository registry, pins, and cached encrypted epoch bundles.

use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use ng_crypto::{verify_epoch_bundle, CryptoError, EpochBundle, RepoPolicy};
use ng_social::SignedSocialEvent;
use ng_sync::LocalStatePin;
use ng_vcs::SignedManifest;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{CoreError, MemberInviteBundle};

const IDENTITY_PUBLIC_FILE: &str = "identity_public.bin";
const REPOS_REGISTRY_FILE: &str = "repos.json";
const REPO_META_DIR: &str = ".netground";
const REPO_STATE_FILE: &str = "repo.bin";

/// Entry in `<state_dir>/repos.json` tracking local Netground repositories.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoRegistryEntry {
    pub repo_id: Uuid,
    pub repo_name: String,
    pub local_path: PathBuf,
}

/// Per-repository local metadata stored at `<repo_path>/.netground/repo.bin`.
///
/// Stores ONLY public/encrypted data (`EpochBundle`s, `SignedManifest`, `SignedSocialEvent`s),
/// `LocalStatePin`, and pushed object IDs — never plaintext secret keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalRepoState {
    pub repo_id: Uuid,
    pub repo_name: String,
    pub epochs: Vec<EpochBundle>,
    pub pin: LocalStatePin,
    pub known_oids: HashSet<String>,
    pub latest_manifest: Option<SignedManifest>,
    pub social_events: Vec<SignedSocialEvent>,
}

impl LocalRepoState {
    /// Construct initial local state for a newly initialized or cloned repository.
    pub fn new(repo_id: Uuid, repo_name: String, epochs: Vec<EpochBundle>) -> Self {
        Self {
            repo_id,
            repo_name,
            epochs,
            pin: LocalStatePin::new(repo_id),
            known_oids: HashSet::new(),
            latest_manifest: None,
            social_events: Vec::new(),
        }
    }

    /// Borrow the latest verified [`EpochBundle`].
    pub fn current_epoch(&self) -> Result<&EpochBundle, CoreError> {
        self.epochs
            .last()
            .ok_or_else(|| CoreError::Store("repository has no epoch bundles".into()))
    }

    /// Return the repository policy from the latest verified epoch.
    pub fn current_policy(&self) -> Result<RepoPolicy, CoreError> {
        Ok(self.current_epoch()?.policy)
    }

    /// Return the short `state_root_fingerprint` for the pinned manifest, if any.
    pub fn state_root_fingerprint(&self) -> Option<String> {
        self.latest_manifest
            .as_ref()
            .map(SignedManifest::state_root_fingerprint)
    }
}

/// File-backed local registry and public identity metadata store.
#[derive(Clone, Debug)]
pub struct LocalStore {
    base_dir: PathBuf,
}

impl LocalStore {
    pub fn new(base_dir: impl Into<PathBuf>) -> Self {
        Self {
            base_dir: base_dir.into(),
        }
    }

    pub fn base_dir(&self) -> &Path {
        &self.base_dir
    }

    pub fn save_identity_public(&self, bundle: &MemberInviteBundle) -> Result<(), CoreError> {
        let bytes = postcard::to_stdvec(bundle)
            .map_err(|e| CoreError::Store(format!("failed to encode invite bundle: {e}")))?;
        write_file_atomic(&self.base_dir.join(IDENTITY_PUBLIC_FILE), &bytes)
    }

    pub fn load_identity_public(&self) -> Result<Option<MemberInviteBundle>, CoreError> {
        let path = self.base_dir.join(IDENTITY_PUBLIC_FILE);
        if !path.exists() {
            return Ok(None);
        }
        let bytes = std::fs::read(&path)?;
        let bundle = postcard::from_bytes::<MemberInviteBundle>(&bytes)
            .map_err(|e| CoreError::Store(format!("corrupt identity_public.bin: {e}")))?;
        Ok(Some(bundle))
    }

    pub fn list_repos(&self) -> Result<Vec<RepoRegistryEntry>, CoreError> {
        let path = self.base_dir.join(REPOS_REGISTRY_FILE);
        if !path.exists() {
            return Ok(Vec::new());
        }
        let bytes = std::fs::read(&path)?;
        serde_json::from_slice(&bytes)
            .map_err(|e| CoreError::Store(format!("corrupt repos.json: {e}")))
    }

    pub fn register_repo(&self, entry: RepoRegistryEntry) -> Result<(), CoreError> {
        let mut entries = self.list_repos()?;
        if let Some(existing) = entries.iter_mut().find(|e| e.repo_id == entry.repo_id) {
            *existing = entry;
        } else {
            entries.push(entry);
        }
        let json = serde_json::to_vec_pretty(&entries)
            .map_err(|e| CoreError::Store(format!("failed to encode repos.json: {e}")))?;
        write_file_atomic(&self.base_dir.join(REPOS_REGISTRY_FILE), &json)
    }
}

/// Path to `<repo_path>/.netground/repo.bin`.
pub fn repo_state_path(repo_path: &Path) -> PathBuf {
    repo_path.join(REPO_META_DIR).join(REPO_STATE_FILE)
}

/// Persist [`LocalRepoState`] atomically inside `<repo_path>/.netground/repo.bin`.
pub fn save_repo_state(repo_path: &Path, state: &LocalRepoState) -> Result<(), CoreError> {
    let bytes = postcard::to_stdvec(state)
        .map_err(|e| CoreError::Store(format!("failed to encode repo state: {e}")))?;
    write_file_atomic(&repo_state_path(repo_path), &bytes)
}

/// Load and cryptographically verify [`LocalRepoState`] from `<repo_path>/.netground/repo.bin`.
pub fn load_repo_state(repo_path: &Path) -> Result<LocalRepoState, CoreError> {
    let path = repo_state_path(repo_path);
    if !path.exists() {
        return Err(CoreError::RepoNotTracked(repo_path.display().to_string()));
    }
    let bytes = std::fs::read(&path)?;
    let state = postcard::from_bytes::<LocalRepoState>(&bytes)
        .map_err(|e| CoreError::Store(format!("corrupt repo.bin: {e}")))?;
    if state.epochs.is_empty() {
        return Err(CoreError::Store(
            "corrupt repo.bin: repository has no epoch bundles".into(),
        ));
    }
    verify_epoch_chain(state.repo_id, &[], &state.epochs)?;
    Ok(state)
}

pub(crate) fn verify_epoch_chain(
    repo_id: Uuid,
    existing: &[EpochBundle],
    incoming: &[EpochBundle],
) -> Result<(), CoreError> {
    let mut prev: Option<&EpochBundle> = existing.last();
    for bundle in incoming {
        if bundle.repo_id != repo_id {
            return Err(CoreError::Crypto(CryptoError::InvalidTransition(
                "epoch bundle repo_id mismatch".into(),
            )));
        }
        verify_epoch_bundle(bundle, prev)?;
        prev = Some(bundle);
    }
    Ok(())
}

/// Atomically write `bytes` to `path` via a same-directory temp file, fsync, and rename.
pub(crate) fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), CoreError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ng-file");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));

    let write_res = (|| -> Result<(), CoreError> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}
