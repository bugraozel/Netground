//! Private per-device reading state. Nothing here goes to the social log or a project backup.
use super::*;
use ng_crypto::{seal_envelope, DeviceIdentity, EncryptedEnvelope};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Conversation {
    pub draft: String,
    pub oid: String,
    pub reply_to: Option<String>,
    pub last_read: Option<String>,
    pub muted: bool,
}

type History = BTreeMap<String, Conversation>;

struct Notebook {
    file: PathBuf,
    device: DeviceIdentity,
    author: [u8; 32],
    aad: AadContext,
}

impl Notebook {
    fn read(&self) -> Result<History, DesktopBackendError> {
        let bytes = match std::fs::read(&self.file) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(History::new()),
            Err(e) => return Err(e.into()),
        };
        let envelope: EncryptedEnvelope = serde_json::from_slice(&bytes)?;
        let key = self
            .device
            .derive_local_subkey("netground-v1-local-conversations");
        let plain = open_envelope(&key, &self.aad, &envelope)?;
        Ok(serde_json::from_slice(&plain)?)
    }
    fn write(&self, history: &History) -> Result<(), DesktopBackendError> {
        let key = self
            .device
            .derive_local_subkey("netground-v1-local-conversations");
        let envelope = seal_envelope(&key, self.aad, &serde_json::to_vec(history)?)?;
        let dir = self
            .file
            .parent()
            .expect("notebook is inside data directory");
        std::fs::create_dir_all(dir)?;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        serde_json::to_writer(&mut file, &envelope)?;
        file.as_file().sync_all()?;
        file.persist(&self.file).map_err(|e| e.error)?;
        Ok(())
    }
}

impl DesktopBackend {
    pub(super) fn require_conversation_access(&self, id: Uuid) -> Result<(), DesktopBackendError> {
        self.notebook(id).map(|_| ())
    }

    fn notebook(&self, id: Uuid) -> Result<Notebook, DesktopBackendError> {
        let path = self.resolve_repo_path(id)?;
        let state = load_repo_state(&path)?;
        let author = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        let device = self
            .vault
            .load_device_identity()?
            .ok_or(CoreError::IdentityNotInitialized)?;
        if !state.current_epoch()?.members.iter().any(|m| {
            m.user_pubkey_hash == author
                && m.devices.iter().any(|d| {
                    d.device_id == device.device_id
                        && &d.signing_vk == device.signing.verifying_key()
                })
        }) {
            return Err(CoreError::Sync(ng_sync::SyncError::Forbidden).into());
        }
        let file = self.data_dir.join("conversations").join(format!(
            "{}-{}-{id}.bin",
            hex_encode(&author),
            device.device_id
        ));
        Ok(Notebook {
            file,
            author,
            device,
            aad: AadContext {
                repo_id: id,
                protocol_version: PROTOCOL_VERSION,
                epoch: 0,
                object_type: ObjectType::LocalConversation,
            },
        })
    }

    pub async fn save_conversation(
        &self,
        id: Uuid,
        channel: &str,
        value: Conversation,
    ) -> Result<(), DesktopBackendError> {
        let channel = normalize_channel_name(channel)?;
        if value.draft.len() > 256 * 1024 || value.oid.len() > 256 {
            return Err(DesktopBackendError::InvalidArgument(
                "Draft too large".into(),
            ));
        }
        for hash in [&value.reply_to, &value.last_read].into_iter().flatten() {
            parse_hex_32(hash)?;
        }
        let _guard = self.conversation_write.lock().await;
        let notebook = self.notebook(id)?;
        let mut history = notebook.read()?;
        if value == Conversation::default() {
            history.remove(&channel);
        } else {
            history.insert(channel, value);
        }
        notebook.write(&history)
    }

    pub(super) fn with_conversations(
        &self,
        id: Uuid,
        mut items: Vec<ng_core::DecryptedFeedItem>,
    ) -> Result<Vec<ChannelInfo>, DesktopBackendError> {
        let notebook = self.notebook(id)?;
        let mut history = notebook.read()?;
        let changes = ng_core::chat::project(&mut items);
        let visibility = ng_core::chat_visibility(&items);
        let mut channels = channel_catalog(&items).0;
        let mut index = HashMap::new();
        for ch in &mut channels {
            ch.resume = history.remove(&ch.id).unwrap_or_default();
            index.insert(ch.id.clone(), ch);
        }
        for item in items {
            let channel = match &item.payload.kind {
                SocialEventKind::ChatNote { message, .. }
                | SocialEventKind::CommitPing { message, .. } => parse_channel_prefix(message).0,
                SocialEventKind::AttachmentMessage { channel_id, .. } => channel_id.clone(),
                SocialEventKind::ReviewComment { .. } => "genel".into(),
                _ => continue,
            };
            let Some(ch) = index.get_mut(&channel) else {
                continue;
            };
            if ch
                .resume
                .last_read
                .as_ref()
                .is_some_and(|hash| *hash == hex_encode(&item.event_hash))
            {
                ch.unread = 0;
            } else if item.author_pubkey_hash != notebook.author
                && !changes.get(&item.event_hash).is_some_and(|c| c.retracted)
                && !visibility.get(&item.event_hash).is_some_and(|v| v.hidden)
            {
                ch.unread += 1;
            }
        }
        Ok(channels)
    }
}
