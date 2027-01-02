//! Chunked CMT-4 encrypted chat attachments, magic-byte safe raster previews, and safe saves.

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ng_crypto::{
    clean_attachment_filename, open_attachment_chunks, seal_attachment_chunks,
    seal_private_channel_message, unwrap_epoch_keys_for_member, AttachmentMeta, AttachmentScopeKey,
    ChannelEpochKey, SocialEpochKey, MAX_ATTACHMENT_BYTES, MAX_INLINE_PREVIEW_BYTES,
};
use ng_social::PrivateChannelAttachmentPayload;
use ng_vcs::EncryptedBlobChunk;

use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentView {
    pub attachment_id: Uuid,
    pub display_name: String,
    pub byte_len: u64,
    pub mime: String,
    pub previewable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentSendResult {
    pub seq: u64,
    pub attachments: Vec<AttachmentView>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentPreviewView {
    pub attachment_id: Uuid,
    pub display_name: String,
    pub mime: String,
    pub byte_len: u64,
    pub previewable: bool,
    pub data_url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SavedAttachmentView {
    pub attachment_id: Uuid,
    pub display_name: String,
    pub byte_len: u64,
    pub path: PathBuf,
}

pub(super) fn attachment_view_from_meta(meta: &AttachmentMeta) -> AttachmentView {
    AttachmentView {
        attachment_id: meta.attachment_id,
        display_name: meta.display_name.clone(),
        byte_len: meta.byte_len,
        mime: meta.sniffed_mime.as_str().to_owned(),
        previewable: meta.sniffed_mime.is_safe_raster_preview()
            && meta.byte_len <= MAX_INLINE_PREVIEW_BYTES,
    }
}

enum LocatedAttachment {
    Public {
        project_epoch: u64,
        channel_id: String,
        meta: AttachmentMeta,
        key: SocialEpochKey,
    },
    Private {
        project_epoch: u64,
        channel_id: String,
        meta: AttachmentMeta,
        key: ChannelEpochKey,
    },
}

pub(super) fn unwrap_social_keys(
    state: &LocalRepoState,
    kems: &[&ng_crypto::HybridKemKeypair],
) -> HashMap<u64, SocialEpochKey> {
    let mut keys = HashMap::new();
    for ep in &state.epochs {
        for kem in kems {
            if let Ok((_, soc, _, hist)) = unwrap_epoch_keys_for_member(ep, kem) {
                keys.entry(soc.epoch).or_insert(soc);
                for h in hist {
                    keys.entry(h.epoch).or_insert(h);
                }
                break;
            }
        }
    }
    keys
}

impl DesktopBackend {
    async fn locate_attachment(
        &self,
        repo_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<(PathBuf, LocatedAttachment), DesktopBackendError> {
        let path = self.resolve_repo_path(repo_id)?;
        let feed = self.feed_for_path(&path).await?;
        let state = load_repo_state(&path)?;
        let device = self
            .vault
            .load_device_identity()?
            .ok_or(CoreError::IdentityNotInitialized)?;
        let root = self.vault.load_root_identity().ok().flatten();
        let mut kems = vec![&device.kem];
        if let Some(root_ref) = root.as_ref() {
            kems.push(&root_ref.recovery_kem);
        }

        // Check authorized private channels first.
        let ledger = self.project_private_ledger(&state, &feed)?;
        for ch in ledger.channels.values() {
            for msg in &ch.messages {
                if let Some(meta) = msg
                    .attachments
                    .iter()
                    .find(|a| a.attachment_id == attachment_id)
                {
                    if let Some(key) = ch.keys.get(&msg.channel_epoch) {
                        return Ok((
                            path,
                            LocatedAttachment::Private {
                                project_epoch: msg.project_epoch,
                                channel_id: msg.channel_id.clone(),
                                meta: meta.clone(),
                                key: key.clone(),
                            },
                        ));
                    }
                }
            }
        }

        // Check public channel attachments.
        let social_keys = unwrap_social_keys(&state, &kems);
        for item in &feed {
            if let SocialEventKind::AttachmentMessage {
                channel_id,
                attachments,
                ..
            } = &item.payload.kind
            {
                if let Some(meta) = attachments
                    .iter()
                    .find(|a| a.attachment_id == attachment_id)
                {
                    if let Some(key) = social_keys.get(&item.epoch) {
                        return Ok((
                            path,
                            LocatedAttachment::Public {
                                project_epoch: item.epoch,
                                channel_id: channel_id.clone(),
                                meta: meta.clone(),
                                key: key.clone(),
                            },
                        ));
                    }
                }
            }
        }

        Err(DesktopBackendError::InvalidArgument(
            "Ek dosya bulunamadı veya erişim izniniz yok.".into(),
        ))
    }

    async fn load_and_open_attachment(
        &self,
        repo_id: Uuid,
        path: &Path,
        located: &LocatedAttachment,
    ) -> Result<(AttachmentMeta, Vec<u8>), DesktopBackendError> {
        let (project_epoch, channel_id, meta, scope) = match located {
            LocatedAttachment::Public {
                project_epoch,
                channel_id,
                meta,
                key,
            } => (
                *project_epoch,
                channel_id.as_str(),
                meta,
                AttachmentScopeKey::Social(key),
            ),
            LocatedAttachment::Private {
                project_epoch,
                channel_id,
                meta,
                key,
            } => (
                *project_epoch,
                channel_id.as_str(),
                meta,
                AttachmentScopeKey::PrivateChannel(key),
            ),
        };
        let blob_ids: Vec<[u8; 32]> = meta.chunk_refs.iter().map(|c| c.blob_id).collect();
        let mut envelopes = HashMap::with_capacity(blob_ids.len());
        if is_p2p(path)? {
            let client = self.p2p_client().await?;
            for blob_id in blob_ids {
                let chunk = client.load_attachment_chunk(repo_id, blob_id).await?;
                envelopes.insert(chunk.blob_id, chunk.envelope);
            }
        } else {
            let client = self.build_authenticated_client().await?;
            let chunks = client.download_attachment_chunks(path, &blob_ids).await?;
            for chunk in chunks {
                envelopes.insert(chunk.blob_id, chunk.envelope);
            }
        }
        let plain =
            open_attachment_chunks(repo_id, project_epoch, channel_id, meta, scope, &envelopes)?;
        Ok((meta.clone(), plain))
    }

    /// Encrypt a local file into `<= 1 MiB` CMT-4 chunks, store/upload them, and publish a
    /// signed attachment message into either a public channel or a private channel.
    pub async fn send_attachment(
        &self,
        repo_id: Uuid,
        channel: &str,
        file_path: &Path,
        caption: &str,
    ) -> Result<AttachmentSendResult, DesktopBackendError> {
        let normalized = normalize_channel_name(channel)?;
        let file_meta = std::fs::metadata(file_path)?;
        if !file_meta.is_file() {
            return Err(DesktopBackendError::InvalidArgument(
                "Seçilen yol geçerli bir dosya değil.".into(),
            ));
        }
        if file_meta.len() == 0 || file_meta.len() > MAX_ATTACHMENT_BYTES {
            return Err(DesktopBackendError::InvalidArgument(
                "Dosya boyutu 1 bayt ile 16 MiB arasında olmalı.".into(),
            ));
        }
        let raw_name = file_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| DesktopBackendError::InvalidArgument("Dosya adı okunamadı.".into()))?;
        let display_name = clean_attachment_filename(raw_name)?;
        let plaintext = Zeroizing::new(std::fs::read(file_path)?);
        let clean_caption = caption.trim().to_owned();

        let _lock = self.channel_write.lock().await;
        let path = self.resolve_repo_path(repo_id)?;
        let feed = self.feed_for_path(&path).await?;
        let state = load_repo_state(&path)?;
        let me = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        let device = self
            .vault
            .load_device_identity()?
            .ok_or(CoreError::IdentityNotInitialized)?;
        let project_epoch = state.current_epoch()?.epoch;
        if !state
            .current_epoch()?
            .member_role(&me)
            .is_some_and(Role::can_write)
        {
            return Err(CoreError::Sync(SyncError::Forbidden).into());
        }

        let is_private = private_channels::is_private_channel_id(&normalized);
        let (meta, chunks, private_ctx) = if is_private {
            let ledger = self.project_private_ledger(&state, &feed)?;
            let ch = ledger.channels.get(&normalized).ok_or_else(|| {
                DesktopBackendError::InvalidArgument(
                    "Bu özel kanala erişiminiz yok veya kanal bulunamadı.".into(),
                )
            })?;
            if !ch.can_send(&me) {
                return Err(DesktopBackendError::InvalidArgument(
                    "Bu özel kanala dosya gönderme yetkiniz yok.".into(),
                ));
            }
            let key = ch.keys.get(&ch.current_epoch).ok_or_else(|| {
                DesktopBackendError::InvalidArgument(
                    "Güncel özel kanal anahtarı bulunamadı.".into(),
                )
            })?;
            let (meta, raw_chunks) = seal_attachment_chunks(
                repo_id,
                project_epoch,
                &normalized,
                &display_name,
                AttachmentScopeKey::PrivateChannel(key),
                &plaintext,
            )?;
            let chunks: Vec<EncryptedBlobChunk> = raw_chunks
                .into_iter()
                .map(|(blob_id, envelope)| EncryptedBlobChunk {
                    blob_id,
                    epoch: project_epoch,
                    envelope,
                })
                .collect();
            (meta, chunks, Some((ch.current_epoch, key.clone())))
        } else {
            self.require_open_chat_channel(&path, &normalized).await?;
            let root = self.vault.load_root_identity().ok().flatten();
            let mut kems = vec![&device.kem];
            if let Some(root_ref) = root.as_ref() {
                kems.push(&root_ref.recovery_kem);
            }
            let social_keys = unwrap_social_keys(&state, &kems);
            let soc_key = social_keys.get(&project_epoch).ok_or_else(|| {
                DesktopBackendError::InvalidArgument("Güncel sohbet anahtarı bulunamadı.".into())
            })?;
            let (meta, raw_chunks) = seal_attachment_chunks(
                repo_id,
                project_epoch,
                &normalized,
                &display_name,
                AttachmentScopeKey::Social(soc_key),
                &plaintext,
            )?;
            let chunks: Vec<EncryptedBlobChunk> = raw_chunks
                .into_iter()
                .map(|(blob_id, envelope)| EncryptedBlobChunk {
                    blob_id,
                    epoch: project_epoch,
                    envelope,
                })
                .collect();
            (meta, chunks, None)
        };

        // Upload / persist encrypted chunks BEFORE publishing the event referencing them.
        if is_p2p(&path)? {
            self.p2p_client()
                .await?
                .store_attachment_chunks(&path, &chunks)
                .await?;
        } else {
            self.build_authenticated_client()
                .await?
                .upload_attachment_chunks(&path, &chunks)
                .await?;
        }

        let view = attachment_view_from_meta(&meta);
        let seq = if let Some((channel_epoch, priv_key)) = private_ctx {
            let display_hint = LocalStore::new(&self.data_dir)
                .load_member_profile_draft(state.repo_id, &me)
                .ok()
                .flatten()
                .map(|d| d.display_name)
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| hex_encode(&me[..4]));
            let payload = PrivateChannelAttachmentPayload {
                channel_id: normalized.clone(),
                channel_epoch,
                author_display_hint: display_hint,
                created_at_unix: chrono::Utc::now().timestamp(),
                caption: clean_caption,
                attachments: vec![meta],
            };
            let payload_bytes = Zeroizing::new(
                postcard::to_stdvec(&payload)
                    .map_err(|e| DesktopBackendError::InvalidArgument(e.to_string()))?,
            );
            let sealed =
                seal_private_channel_message(repo_id, &normalized, &priv_key, &payload_bytes)?;
            if is_p2p(&path)? {
                self.send_p2p_event(
                    &path,
                    SocialEventKind::PrivateChannelAttachment {
                        channel_id: normalized,
                        channel_epoch,
                        sealed,
                    },
                )
                .await?
            } else {
                self.build_authenticated_client()
                    .await?
                    .publish_private_channel_attachment(&path, normalized, channel_epoch, sealed)
                    .await?
            }
        } else if is_p2p(&path)? {
            self.send_p2p_event(
                &path,
                SocialEventKind::AttachmentMessage {
                    channel_id: normalized,
                    caption: clean_caption,
                    attachments: vec![meta],
                },
            )
            .await?
        } else {
            self.build_authenticated_client()
                .await?
                .publish_attachment_message(&path, normalized, clean_caption, vec![meta])
                .await?
        };

        Ok(AttachmentSendResult {
            seq,
            attachments: vec![view],
        })
    }

    /// Return a safe base64 `data:` URI preview ONLY for magic-byte-verified PNG/JPEG/WebP
    /// images within `MAX_INLINE_PREVIEW_BYTES`. SVG and all other types return `previewable: false`.
    pub async fn get_attachment_preview(
        &self,
        repo_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<AttachmentPreviewView, DesktopBackendError> {
        let (path, located) = self.locate_attachment(repo_id, attachment_id).await?;
        let meta = match &located {
            LocatedAttachment::Public { meta, .. } | LocatedAttachment::Private { meta, .. } => {
                meta
            }
        };
        if !meta.sniffed_mime.is_safe_raster_preview() || meta.byte_len > MAX_INLINE_PREVIEW_BYTES {
            return Ok(AttachmentPreviewView {
                attachment_id: meta.attachment_id,
                display_name: meta.display_name.clone(),
                mime: meta.sniffed_mime.as_str().to_owned(),
                byte_len: meta.byte_len,
                previewable: false,
                data_url: None,
            });
        }
        let (verified_meta, plain) = self
            .load_and_open_attachment(repo_id, &path, &located)
            .await?;
        let b64 = BASE64_STANDARD.encode(&plain);
        let mime = verified_meta.sniffed_mime.as_str().to_owned();
        Ok(AttachmentPreviewView {
            attachment_id: verified_meta.attachment_id,
            display_name: verified_meta.display_name,
            byte_len: verified_meta.byte_len,
            previewable: true,
            data_url: Some(format!("data:{mime};base64,{b64}")),
            mime,
        })
    }

    /// Lookup sanitized filename for a save dialog without decrypting file contents yet.
    pub async fn attachment_display_name(
        &self,
        repo_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<String, DesktopBackendError> {
        let (_, located) = self.locate_attachment(repo_id, attachment_id).await?;
        let meta = match located {
            LocatedAttachment::Public { meta, .. } | LocatedAttachment::Private { meta, .. } => {
                meta
            }
        };
        Ok(clean_attachment_filename(&meta.display_name)?)
    }

    /// Decrypt, verify integrity & MIME, and write an attachment safely to `dest_path`.
    /// Refuses silent overwrite when `create_new` is true.
    pub async fn save_attachment(
        &self,
        repo_id: Uuid,
        attachment_id: Uuid,
        dest_path: &Path,
        allow_overwrite: bool,
    ) -> Result<SavedAttachmentView, DesktopBackendError> {
        let (path, located) = self.locate_attachment(repo_id, attachment_id).await?;
        let (meta, plain) = self
            .load_and_open_attachment(repo_id, &path, &located)
            .await?;
        if let Some(parent) = dest_path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true);
        if allow_overwrite {
            opts.create(true).truncate(true);
        } else {
            opts.create_new(true);
        }
        let mut file = opts.open(dest_path)?;
        file.write_all(&plain)?;
        file.sync_all()?;
        Ok(SavedAttachmentView {
            attachment_id: meta.attachment_id,
            display_name: meta.display_name,
            byte_len: meta.byte_len,
            path: dest_path.to_path_buf(),
        })
    }
}
