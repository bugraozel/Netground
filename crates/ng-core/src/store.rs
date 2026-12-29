//! Local public identity metadata, repository registry, pins, and cached encrypted epoch bundles.

use std::collections::HashSet;
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};

use ng_crypto::{verify_epoch_bundle, CryptoError, EpochBundle, RepoPolicy};
use ng_social::SignedSocialEvent;
use ng_sync::LocalStatePin;
use ng_vcs::SignedManifest;
use rand::RngExt;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{CoreError, MemberInviteBundle};

const IDENTITY_PUBLIC_FILE: &str = "identity_public.bin";
const REPOS_REGISTRY_FILE: &str = "repos.json";
const REPO_META_DIR: &str = ".netground";
const REPO_STATE_FILE: &str = "repo.bin";
const REPO_STATE_MAGIC: &[u8; 4] = b"NGRS";
const REPO_STATE_VERSION: u8 = 2;
const P2P_NODE_SEED_FILE: &str = "p2p_node.seed";
const P2P_NODE_SEED_LEN: usize = 32;

/// Synchronization backend mode persisted per repository in `repo.bin` (v2+) and `repos.json`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum RepoSyncMode {
    #[default]
    Server,
    P2p,
}

/// Entry in `<state_dir>/repos.json` tracking local Netground repositories.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoRegistryEntry {
    pub repo_id: Uuid,
    pub repo_name: String,
    pub local_path: PathBuf,
    #[serde(default)]
    pub sync_mode: RepoSyncMode,
}

impl RepoRegistryEntry {
    /// A moved checkout may have been replaced by an unrelated project.
    pub fn verified_state(&self) -> Result<LocalRepoState, CoreError> {
        let state = load_repo_state(&self.local_path)?;
        if state.repo_id != self.repo_id || state.sync_mode != self.sync_mode {
            return Err(CoreError::Store(
                "project folder no longer matches registry".into(),
            ));
        }
        Ok(state)
    }
}

/// Per-repository local metadata stored at `<repo_path>/.netground/repo.bin`.
///
/// Stores ONLY public/encrypted data (`EpochBundle`s, `SignedManifest`, `SignedSocialEvent`s),
/// `LocalStatePin`, pushed object IDs, and `sync_mode` — never plaintext secret keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalRepoState {
    pub repo_id: Uuid,
    pub repo_name: String,
    pub epochs: Vec<EpochBundle>,
    pub pin: LocalStatePin,
    pub known_oids: HashSet<String>,
    pub latest_manifest: Option<SignedManifest>,
    pub social_events: Vec<SignedSocialEvent>,
    pub sync_mode: RepoSyncMode,
}

/// Legacy Phase 1–3 `repo.bin` schema (no magic header, no `sync_mode` field).
#[derive(Deserialize)]
struct LocalRepoStateV1 {
    repo_id: Uuid,
    repo_name: String,
    epochs: Vec<EpochBundle>,
    pin: LocalStatePin,
    known_oids: HashSet<String>,
    latest_manifest: Option<SignedManifest>,
    social_events: Vec<SignedSocialEvent>,
}

impl From<LocalRepoStateV1> for LocalRepoState {
    fn from(v1: LocalRepoStateV1) -> Self {
        Self {
            repo_id: v1.repo_id,
            repo_name: v1.repo_name,
            epochs: v1.epochs,
            pin: v1.pin,
            known_oids: v1.known_oids,
            latest_manifest: v1.latest_manifest,
            social_events: v1.social_events,
            sync_mode: RepoSyncMode::Server,
        }
    }
}

/// Versioned v2 `repo.bin` wire schema (borrowed view for zero-copy encoding).
#[derive(Serialize)]
struct LocalRepoStateV2Ref<'a> {
    repo_id: Uuid,
    repo_name: &'a str,
    epochs: &'a [EpochBundle],
    pin: &'a LocalStatePin,
    known_oids: &'a HashSet<String>,
    latest_manifest: &'a Option<SignedManifest>,
    social_events: &'a [SignedSocialEvent],
    sync_mode: RepoSyncMode,
}

/// Versioned v2 `repo.bin` wire schema (owned view for decoding).
#[derive(Deserialize)]
struct LocalRepoStateV2 {
    repo_id: Uuid,
    repo_name: String,
    epochs: Vec<EpochBundle>,
    pin: LocalStatePin,
    known_oids: HashSet<String>,
    latest_manifest: Option<SignedManifest>,
    social_events: Vec<SignedSocialEvent>,
    sync_mode: RepoSyncMode,
}

impl From<LocalRepoStateV2> for LocalRepoState {
    fn from(v2: LocalRepoStateV2) -> Self {
        Self {
            repo_id: v2.repo_id,
            repo_name: v2.repo_name,
            epochs: v2.epochs,
            pin: v2.pin,
            known_oids: v2.known_oids,
            latest_manifest: v2.latest_manifest,
            social_events: v2.social_events,
            sync_mode: v2.sync_mode,
        }
    }
}

impl LocalRepoState {
    /// A project-scoped reference for display. Authorization uses the member's full identity.
    pub fn member_tag(&self, member_hash: &[u8; 32]) -> String {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"netground-member-tag-v1");
        hasher.update(self.repo_id.as_bytes());
        hasher.update(member_hash);
        let hex = hasher.finalize().to_hex();
        format!("#{}", &hex[..32])
    }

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
            sync_mode: RepoSyncMode::Server,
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

/// A local profile edit awaiting a project username confirmation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberProfileDraft {
    pub display_name: String,
    pub requested_username: String,
}

impl MemberProfileDraft {
    pub fn new(display_name: &str, requested_username: &str) -> Result<Self, CoreError> {
        let display_name = display_name.trim();
        if display_name.is_empty()
            || display_name.chars().count() > 64
            || display_name.chars().any(char::is_control)
        {
            return Err(CoreError::InvalidArgument(
                "Görünen ad 1–64 karakter olmalı.".into(),
            ));
        }
        if !(3..=32).contains(&requested_username.len())
            || !requested_username
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(CoreError::InvalidArgument(
                "Kullanıcı adı 3–32 karakter olmalı. Harf, rakam ve alt çizgi kullanabilirsin."
                    .into(),
            ));
        }
        Ok(Self {
            display_name: display_name.to_owned(),
            requested_username: requested_username.to_ascii_lowercase(),
        })
    }
}

impl LocalStore {
    fn member_profile_draft_path(&self, repo_id: Uuid, member_hash: &[u8; 32]) -> PathBuf {
        let identity = blake3::Hash::from(*member_hash).to_hex();
        self.base_dir
            .join("member-profile-drafts")
            .join(repo_id.to_string())
            .join(format!("{identity}.json"))
    }

    pub fn load_member_profile_draft(
        &self,
        repo_id: Uuid,
        member_hash: &[u8; 32],
    ) -> Result<Option<MemberProfileDraft>, CoreError> {
        match std::fs::read(self.member_profile_draft_path(repo_id, member_hash)) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .map_err(|e| CoreError::Store(format!("invalid member profile draft: {e}"))),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    pub fn save_member_profile_draft(
        &self,
        repo_id: Uuid,
        member_hash: &[u8; 32],
        display_name: &str,
        requested_username: &str,
    ) -> Result<MemberProfileDraft, CoreError> {
        let draft = MemberProfileDraft::new(display_name, requested_username)?;
        let bytes = serde_json::to_vec(&draft)
            .map_err(|e| CoreError::Store(format!("failed to encode member profile draft: {e}")))?;
        write_file_atomic_with_mode(
            &self.member_profile_draft_path(repo_id, member_hash),
            &bytes,
            Some(0o600),
        )?;
        Ok(draft)
    }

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

/// Persist [`LocalRepoState`] atomically inside `<repo_path>/.netground/repo.bin`
/// using the versioned `b"NGRS" || 2u8 || postcard(LocalRepoStateV2)` envelope.
pub fn save_repo_state(repo_path: &Path, state: &LocalRepoState) -> Result<(), CoreError> {
    let bytes = encode_repo_state(state)?;
    write_file_atomic(&repo_state_path(repo_path), &bytes)
}

/// Load and cryptographically verify [`LocalRepoState`] from `<repo_path>/.netground/repo.bin`.
///
/// Files starting with `b"NGRS"` are decoded strictly according to their header version byte
/// (currently `2`). Legacy Phase 1–3 files without the magic header fall back cleanly to
/// `LocalRepoStateV1` with `sync_mode = RepoSyncMode::Server`.
pub fn load_repo_state(repo_path: &Path) -> Result<LocalRepoState, CoreError> {
    let path = repo_state_path(repo_path);
    if !path.exists() {
        return Err(CoreError::RepoNotTracked(repo_path.display().to_string()));
    }
    let bytes = std::fs::read(&path)?;
    let state = decode_repo_state(&bytes)?;
    if state.epochs.is_empty() {
        return Err(CoreError::Store(
            "corrupt repo.bin: repository has no epoch bundles".into(),
        ));
    }
    verify_epoch_chain(state.repo_id, &[], &state.epochs)?;
    Ok(state)
}

fn encode_repo_state(state: &LocalRepoState) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::with_capacity(REPO_STATE_MAGIC.len() + 1);
    out.extend_from_slice(REPO_STATE_MAGIC);
    out.push(REPO_STATE_VERSION);
    let view = LocalRepoStateV2Ref {
        repo_id: state.repo_id,
        repo_name: &state.repo_name,
        epochs: &state.epochs,
        pin: &state.pin,
        known_oids: &state.known_oids,
        latest_manifest: &state.latest_manifest,
        social_events: &state.social_events,
        sync_mode: state.sync_mode,
    };
    postcard::to_extend(&view, out)
        .map_err(|e| CoreError::Store(format!("failed to encode repo state: {e}")))
}

fn decode_repo_state(bytes: &[u8]) -> Result<LocalRepoState, CoreError> {
    if bytes.starts_with(REPO_STATE_MAGIC) {
        let version = match bytes.get(REPO_STATE_MAGIC.len()) {
            Some(&v) => v,
            None => {
                return Err(CoreError::Store(
                    "unsupported repo.bin version: missing version byte".into(),
                ));
            }
        };
        if version != REPO_STATE_VERSION {
            return Err(CoreError::Store(format!(
                "unsupported repo.bin version: {version}"
            )));
        }
        let payload = &bytes[REPO_STATE_MAGIC.len() + 1..];
        let (v2, rest) = postcard::take_from_bytes::<LocalRepoStateV2>(payload)
            .map_err(|e| CoreError::Store(format!("corrupt repo.bin: {e}")))?;
        if !rest.is_empty() {
            return Err(CoreError::Store(
                "corrupt repo.bin: unexpected trailing bytes".into(),
            ));
        }
        Ok(v2.into())
    } else {
        let (v1, rest) = postcard::take_from_bytes::<LocalRepoStateV1>(bytes)
            .map_err(|e| CoreError::Store(format!("corrupt repo.bin: {e}")))?;
        if !rest.is_empty() {
            return Err(CoreError::Store(
                "corrupt repo.bin: unexpected trailing bytes".into(),
            ));
        }
        Ok(v1.into())
    }
}

/// Load or generate the 32-byte persistent P2P node secret seed at `<state_dir>/p2p_node.seed`.
///
/// Newly created seeds are generated from the OS CSPRNG, checked to be non-zero, written to a
/// unique `0o600` temp file (on Unix), and published atomically without overwrite via `hard_link`
/// (falling back to `create_new` on filesystems returning `ErrorKind::Unsupported`). Existing
/// entries are checked against symlinks/reparse points, non-regular files, and insecure Unix
/// permissions (`mode & 0o077 != 0`), then read with a bounded 33-byte limit directly into a
/// `Zeroizing` buffer.
pub fn load_or_create_p2p_node_seed(state_dir: &Path) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let path = state_dir.join(P2P_NODE_SEED_FILE);
    if let Some(seed) = read_existing_p2p_node_seed(&path)? {
        return Ok(seed);
    }
    create_new_p2p_node_seed(state_dir, &path)
}

fn read_existing_p2p_node_seed(path: &Path) -> Result<Option<Zeroizing<[u8; 32]>>, CoreError> {
    let pre_meta = match std::fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(CoreError::Io(err)),
    };
    validate_p2p_seed_metadata(&pre_meta)?;

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = match opts.open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(CoreError::Io(err)),
    };
    validate_p2p_seed_metadata(&file.metadata()?)?;

    let mut buf = Zeroizing::new([0u8; P2P_NODE_SEED_LEN + 1]);
    let mut limited = file.take(buf.len() as u64);
    let mut filled = 0usize;
    loop {
        match limited.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => {
                filled += n;
                if filled == buf.len() {
                    break;
                }
            }
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(err) => return Err(CoreError::Io(err)),
        }
    }
    if filled != P2P_NODE_SEED_LEN {
        return Err(CoreError::Store(format!(
            "corrupt {P2P_NODE_SEED_FILE}: expected {P2P_NODE_SEED_LEN} bytes, got {filled}{}",
            if filled > P2P_NODE_SEED_LEN { "+" } else { "" }
        )));
    }
    let mut seed = Zeroizing::new([0u8; P2P_NODE_SEED_LEN]);
    seed.copy_from_slice(&buf[..P2P_NODE_SEED_LEN]);
    if seed.iter().all(|&b| b == 0) {
        return Err(CoreError::Store(format!(
            "corrupt {P2P_NODE_SEED_FILE}: seed must not be all zeros"
        )));
    }
    Ok(Some(seed))
}

fn validate_p2p_seed_metadata(meta: &std::fs::Metadata) -> Result<(), CoreError> {
    if meta.file_type().is_symlink() {
        return Err(CoreError::Store(format!(
            "refusing symlink for {P2P_NODE_SEED_FILE}"
        )));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt as _;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(CoreError::Store(format!(
                "refusing reparse point for {P2P_NODE_SEED_FILE}"
            )));
        }
    }
    if !meta.file_type().is_file() {
        return Err(CoreError::Store(format!(
            "refusing non-regular file for {P2P_NODE_SEED_FILE}"
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(CoreError::Store(format!(
                "insecure permissions on {P2P_NODE_SEED_FILE}: mode {mode:04o} allows group/other access"
            )));
        }
    }
    Ok(())
}

fn create_new_p2p_node_seed(
    state_dir: &Path,
    path: &Path,
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    std::fs::create_dir_all(state_dir)?;
    let mut seed = Zeroizing::new([0u8; P2P_NODE_SEED_LEN]);
    rand::rng().fill(&mut *seed);
    if seed.iter().all(|&b| b == 0) {
        return Err(CoreError::Store(
            "CSPRNG produced an all-zero P2P node seed".into(),
        ));
    }

    let tmp_path = state_dir.join(format!(".{P2P_NODE_SEED_FILE}.{}.tmp", Uuid::new_v4()));
    let write_res = (|| -> Result<(), CoreError> {
        let mut file = open_create_new_secret_file(&tmp_path)?;
        file.write_all(seed.as_slice())?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }

    let link_res = std::fs::hard_link(&tmp_path, path);
    let _ = std::fs::remove_file(&tmp_path);
    match link_res {
        Ok(()) => Ok(seed),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => read_winning_p2p_node_seed(path),
        Err(err) if err.kind() == ErrorKind::Unsupported => {
            create_seed_without_hard_link(path, seed)
        }
        Err(err) => Err(CoreError::Io(err)),
    }
}

fn create_seed_without_hard_link(
    path: &Path,
    seed: Zeroizing<[u8; 32]>,
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let mut file = match open_create_new_secret_file(path) {
        Ok(file) => file,
        Err(CoreError::Io(err)) if err.kind() == ErrorKind::AlreadyExists => {
            return read_winning_p2p_node_seed(path);
        }
        Err(err) => return Err(err),
    };
    let write_res = (|| -> Result<(), CoreError> {
        file.write_all(seed.as_slice())?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(err);
    }
    Ok(seed)
}

fn read_winning_p2p_node_seed(path: &Path) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    read_existing_p2p_node_seed(path)?.ok_or_else(|| {
        CoreError::Store(format!(
            "{P2P_NODE_SEED_FILE} disappeared while resolving concurrent creation"
        ))
    })
}

fn open_create_new_secret_file(path: &Path) -> Result<std::fs::File, CoreError> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let file = opts.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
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
    write_file_atomic_with_mode(path, bytes, None)
}

/// Atomically write `bytes` to `path`, applying `mode` on Unix before rename so umask cannot
/// weaken secret file permissions.
pub(crate) fn write_file_atomic_with_mode(
    path: &Path,
    bytes: &[u8],
    #[cfg_attr(not(unix), allow(unused_variables))] mode: Option<u32>,
) -> Result<(), CoreError> {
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
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if let Some(m) = mode {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(m);
        }
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        if let Some(m) = mode {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(m))?;
        }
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
