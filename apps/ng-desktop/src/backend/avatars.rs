//! Owner-bound, metadata-stripped encrypted raster avatars and honest member activity projection.

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use ng_crypto::{open_profile_avatar, seal_profile_avatar, MAX_AVATAR_BYTES};
use ng_vcs::EncryptedBlobChunk;

use super::attachments::unwrap_social_keys;
use super::*;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberAvatarView {
    pub user_pubkey_hash: String,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub data_url: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberActivityView {
    pub user_pubkey_hash: String,
    pub last_verified_event_unix: Option<i64>,
    pub active_p2p_peer: bool,
}

impl DesktopBackend {
    /// Sanitize, strip EXIF/metadata, encrypt, store, and publish the caller's signed avatar
    /// (or clear it when `file_path` is `None`).
    pub async fn set_profile_avatar(
        &self,
        repo_id: Uuid,
        file_path: Option<&Path>,
    ) -> Result<Option<MemberAvatarView>, DesktopBackendError> {
        let _lock = self.channel_write.lock().await;
        let path = self.resolve_repo_path(repo_id)?;
        let _ = self.feed_for_path(&path).await?;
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

        let Some(src_path) = file_path else {
            if is_p2p(&path)? {
                self.send_p2p_event(&path, SocialEventKind::ProfileAvatar { avatar: None })
                    .await?;
            } else {
                self.build_authenticated_client()
                    .await?
                    .publish_profile_avatar(&path, None)
                    .await?;
            }
            return Ok(None);
        };

        let meta_fs = std::fs::metadata(src_path)?;
        if !meta_fs.is_file() {
            return Err(DesktopBackendError::InvalidArgument(
                "Seçilen avatar yolu geçerli bir dosya değil.".into(),
            ));
        }
        if meta_fs.len() == 0 || meta_fs.len() > MAX_AVATAR_BYTES as u64 {
            return Err(DesktopBackendError::InvalidArgument(
                "Avatar dosyası 1 bayt ile 256 KiB arasında olmalı.".into(),
            ));
        }
        let raw_bytes = Zeroizing::new(std::fs::read(src_path)?);
        let root = self.vault.load_root_identity().ok().flatten();
        let mut kems = vec![&device.kem];
        if let Some(root_ref) = root.as_ref() {
            kems.push(&root_ref.recovery_kem);
        }
        let social_keys = unwrap_social_keys(&state, &kems);
        let soc_key = social_keys.get(&project_epoch).ok_or_else(|| {
            DesktopBackendError::InvalidArgument("Güncel proje sohbet anahtarı bulunamadı.".into())
        })?;
        let (meta, blob_id, env) =
            seal_profile_avatar(repo_id, project_epoch, me, soc_key, &raw_bytes)?;
        let chunk = EncryptedBlobChunk {
            blob_id,
            epoch: project_epoch,
            envelope: env.clone(),
        };

        if is_p2p(&path)? {
            self.p2p_client()
                .await?
                .store_attachment_chunks(&path, &[chunk])
                .await?;
            self.send_p2p_event(
                &path,
                SocialEventKind::ProfileAvatar {
                    avatar: Some(meta.clone()),
                },
            )
            .await?;
        } else {
            self.build_authenticated_client()
                .await?
                .upload_attachment_chunks(&path, &[chunk])
                .await?;
            self.build_authenticated_client()
                .await?
                .publish_profile_avatar(&path, Some(meta.clone()))
                .await?;
        }

        let sanitized = open_profile_avatar(repo_id, project_epoch, &me, &meta, soc_key, &env)?;
        let mime = sanitized.mime.as_str().to_owned();
        let b64 = BASE64_STANDARD.encode(&sanitized.bytes);
        Ok(Some(MemberAvatarView {
            user_pubkey_hash: hex_encode(&me),
            data_url: format!("data:{mime};base64,{b64}"),
            mime,
            width: sanitized.width,
            height: sanitized.height,
        }))
    }

    /// List verified member avatars projected from the signed project feed.
    /// Rejects any avatar whose `owner_pubkey_hash` does not match the event author.
    pub async fn list_member_avatars(
        &self,
        repo_id: Uuid,
    ) -> Result<Vec<MemberAvatarView>, DesktopBackendError> {
        let path = self.resolve_repo_path(repo_id)?;
        let mut feed = self.feed_for_path(&path).await?;
        feed.sort_by_key(|item| (item.epoch, item.seq, item.event_hash));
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
        let social_keys = unwrap_social_keys(&state, &kems);

        let mut latest: BTreeMap<[u8; 32], Option<(u64, ng_crypto::ProfileAvatarMeta)>> =
            BTreeMap::new();
        for item in feed {
            if let SocialEventKind::ProfileAvatar { avatar } = item.payload.kind {
                match avatar {
                    Some(meta) if meta.owner_pubkey_hash == item.author_pubkey_hash => {
                        latest.insert(item.author_pubkey_hash, Some((item.epoch, meta)));
                    }
                    None => {
                        latest.insert(item.author_pubkey_hash, None);
                    }
                    Some(_) => {}
                }
            }
        }

        let is_p2p_repo = is_p2p(&path)?;
        let mut out = Vec::new();
        for (owner, entry) in latest {
            let Some((epoch, meta)) = entry else {
                continue;
            };
            let Some(soc_key) = social_keys.get(&epoch) else {
                continue;
            };
            let chunk_res = if is_p2p_repo {
                self.p2p_client()
                    .await?
                    .load_attachment_chunk(repo_id, meta.blob_id)
                    .await
                    .map_err(DesktopBackendError::from)
            } else {
                self.build_authenticated_client()
                    .await?
                    .download_attachment_chunks(&path, &[meta.blob_id])
                    .await
                    .map_err(DesktopBackendError::from)
                    .and_then(|mut v| {
                        v.pop().ok_or_else(|| {
                            DesktopBackendError::InvalidArgument("Avatar blob missing".into())
                        })
                    })
            };
            let Ok(chunk) = chunk_res else {
                continue;
            };
            let Ok(sanitized) =
                open_profile_avatar(repo_id, epoch, &owner, &meta, soc_key, &chunk.envelope)
            else {
                continue;
            };
            let mime = sanitized.mime.as_str().to_owned();
            let b64 = BASE64_STANDARD.encode(&sanitized.bytes);
            out.push(MemberAvatarView {
                user_pubkey_hash: hex_encode(&owner),
                data_url: format!("data:{mime};base64,{b64}"),
                mime,
                width: sanitized.width,
                height: sanitized.height,
            });
        }
        Ok(out)
    }

    /// Return strictly honest per-member activity derived from verified signed events.
    /// Never fabricates green "online" status for disconnected or hosted-idle peers.
    pub async fn list_member_activity(
        &self,
        repo_id: Uuid,
    ) -> Result<Vec<MemberActivityView>, DesktopBackendError> {
        let path = self.resolve_repo_path(repo_id)?;
        let feed = self.feed_for_path(&path).await?;
        let state = load_repo_state(&path)?;
        let max_valid_ts = chrono::Utc::now().timestamp().saturating_add(300);

        let mut last_seen: HashMap<[u8; 32], i64> = HashMap::new();
        for item in &feed {
            let ts = item.payload.created_at_unix;
            if ts > 0 && ts <= max_valid_ts {
                last_seen
                    .entry(item.author_pubkey_hash)
                    .and_modify(|cur| *cur = (*cur).max(ts))
                    .or_insert(ts);
            }
        }

        let members = state
            .current_epoch()?
            .members
            .iter()
            .map(|m| MemberActivityView {
                user_pubkey_hash: hex_encode(&m.user_pubkey_hash),
                last_verified_event_unix: last_seen.get(&m.user_pubkey_hash).copied(),
                active_p2p_peer: false,
            })
            .collect();
        Ok(members)
    }
}
