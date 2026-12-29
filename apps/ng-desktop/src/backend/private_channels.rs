//! Cryptographically isolated private team channels with admin-signed epoch key rotation.

use super::*;
use ng_core::private_channels::{PrivateChannelLedger, PrivateChannelState};
use ng_crypto::{
    create_private_channel_epoch, rotate_private_channel_epoch, seal_private_channel_message,
    validate_private_channel_id, ChannelEpochBundle, PrivateChannelMetadata,
};
use ng_social::PrivateChannelMessagePayload;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrivateChannelView {
    pub id: String,
    pub title: String,
    pub topic: String,
    pub channel_epoch: u64,
    pub history_policy: String,
    pub member_hashes: Vec<String>,
    pub can_send: bool,
    pub is_admin: bool,
    pub message_count: usize,
}

pub(super) fn is_private_channel_id(id: &str) -> bool {
    id.trim().to_ascii_lowercase().starts_with("priv-")
}

fn history_policy_label(policy: SocialHistoryPolicy) -> &'static str {
    match policy {
        SocialHistoryPolicy::FromJoin => "from_join",
        SocialHistoryPolicy::Full => "full",
    }
}

fn parse_history_policy(raw: Option<&str>) -> Result<SocialHistoryPolicy, DesktopBackendError> {
    match raw.map(str::trim).unwrap_or("from_join") {
        "" | "from_join" => Ok(SocialHistoryPolicy::FromJoin),
        "full" => Ok(SocialHistoryPolicy::Full),
        _ => Err(DesktopBackendError::InvalidArgument(
            "Geçersiz özel kanal geçmiş politikası.".into(),
        )),
    }
}

fn generate_private_channel_id(title: &str) -> String {
    let mut slug = String::new();
    let mut last_dash = false;
    for ch in title.trim().chars() {
        if slug.len() >= 24 {
            break;
        }
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_lowercase() || lower.is_ascii_digit() {
            slug.push(lower);
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
    }
    while slug.ends_with('-') {
        slug.pop();
    }
    if slug.is_empty() {
        slug.push_str("kanal");
    }
    let suffix = &Uuid::new_v4().simple().to_string()[..8];
    format!("priv-{slug}-{suffix}")
}

fn require_admin_signer<'a>(
    state: &'a LocalRepoState,
    me: [u8; 32],
    device: &ng_crypto::DeviceIdentity,
) -> Result<([u8; 32], &'a EpochBundle), DesktopBackendError> {
    let epoch = state.current_epoch()?;
    let member = epoch
        .members
        .iter()
        .find(|m| m.user_pubkey_hash == me && m.role == Role::Admin)
        .ok_or_else(|| {
            DesktopBackendError::InvalidArgument(
                "Bu işlem için proje yöneticisi yetkisi gerekir.".into(),
            )
        })?;
    if !member
        .devices
        .iter()
        .any(|d| d.device_id == device.device_id && &d.signing_vk == device.signing.verifying_key())
    {
        return Err(DesktopBackendError::InvalidArgument(
            "Bu cihaz yönetici anahtarıyla kayıtlı değil.".into(),
        ));
    }
    Ok((me, epoch))
}

fn view_from_state(ch: &PrivateChannelState, me: [u8; 32], is_admin: bool) -> PrivateChannelView {
    let meta = ch.metadata.as_ref();
    PrivateChannelView {
        id: ch.channel_id.clone(),
        title: meta.map_or_else(|| ch.channel_id.clone(), |m| m.title.clone()),
        topic: meta.map_or_else(String::new, |m| m.topic.clone()),
        channel_epoch: ch.current_epoch,
        history_policy: history_policy_label(ch.history_policy).to_owned(),
        member_hashes: ch.members.iter().map(|h| hex_encode(h)).collect(),
        can_send: ch.can_send(&me),
        is_admin,
        message_count: ch.messages.len(),
    }
}

fn validate_member_list(
    raw_hashes: &[String],
    epoch: &EpochBundle,
    fallback_admin: [u8; 32],
) -> Result<Vec<[u8; 32]>, DesktopBackendError> {
    let mut set = BTreeSet::new();
    for raw in raw_hashes {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed = parse_hex_32(trimmed)?;
        if epoch.member_role(&parsed).is_none() {
            return Err(DesktopBackendError::InvalidArgument(
                "Seçilen kişi aktif proje üyesi değil.".into(),
            ));
        }
        set.insert(parsed);
    }
    if !set
        .iter()
        .any(|h| epoch.member_role(h) == Some(Role::Admin))
    {
        set.insert(fallback_admin);
    }
    Ok(set.into_iter().collect())
}

impl DesktopBackend {
    pub(super) async fn publish_private_epoch(
        &self,
        path: &Path,
        bundle: ChannelEpochBundle,
    ) -> Result<u64, DesktopBackendError> {
        if is_p2p(path)? {
            self.send_p2p_event(
                path,
                SocialEventKind::PrivateChannelEpoch {
                    bundle: Box::new(bundle),
                },
            )
            .await
        } else {
            Ok(self
                .build_authenticated_client()
                .await?
                .publish_private_channel_epoch(path, bundle)
                .await?)
        }
    }

    pub(super) async fn publish_private_message(
        &self,
        path: &Path,
        channel_id: String,
        channel_epoch: u64,
        sealed: ng_crypto::EncryptedEnvelope,
    ) -> Result<u64, DesktopBackendError> {
        if is_p2p(path)? {
            self.send_p2p_event(
                path,
                SocialEventKind::PrivateChannelMessage {
                    channel_id,
                    channel_epoch,
                    sealed,
                },
            )
            .await
        } else {
            Ok(self
                .build_authenticated_client()
                .await?
                .publish_private_channel_message(path, channel_id, channel_epoch, sealed)
                .await?)
        }
    }

    pub(super) async fn carry_private_channels_if_needed(
        &self,
        path: &Path,
        policy: SocialHistoryPolicy,
        bundles: Vec<ChannelEpochBundle>,
    ) -> Result<(), DesktopBackendError> {
        if policy == SocialHistoryPolicy::FromJoin && !bundles.is_empty() {
            if is_p2p(path)? {
                self.send_p2p_event(path, SocialEventKind::PrivateChannelCarry { bundles })
                    .await?;
            } else {
                self.build_authenticated_client()
                    .await?
                    .publish_private_channel_carry(path, bundles)
                    .await?;
            }
        }
        Ok(())
    }

    pub(super) fn project_private_ledger(
        &self,
        state: &LocalRepoState,
        items: &[ng_core::DecryptedFeedItem],
    ) -> Result<PrivateChannelLedger, DesktopBackendError> {
        let device = self
            .vault
            .load_device_identity()?
            .ok_or(CoreError::IdentityNotInitialized)?;
        let root = self.vault.load_root_identity().ok().flatten();
        let mut member_kems = vec![&device.kem];
        if let Some(root_ref) = root.as_ref() {
            member_kems.push(&root_ref.recovery_kem);
        }
        Ok(PrivateChannelLedger::from_feed(
            state.repo_id,
            &state.epochs,
            items,
            &member_kems,
        ))
    }

    /// Create a cryptographically isolated private channel (Admin only).
    pub async fn create_private_channel(
        &self,
        repo_id: Uuid,
        title: &str,
        topic: &str,
        member_hashes: &[String],
        history_policy: Option<&str>,
    ) -> Result<PrivateChannelView, DesktopBackendError> {
        let clean_title = title.trim();
        let clean_topic = topic.trim();
        if clean_title.is_empty() {
            return Err(DesktopBackendError::InvalidArgument(
                "Özel kanal adı gerekli.".into(),
            ));
        }
        let policy = parse_history_policy(history_policy)?;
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
        let (admin_hash, epoch) = require_admin_signer(&state, me, &device)?;
        let members = validate_member_list(member_hashes, epoch, admin_hash)?;
        let channel_id = generate_private_channel_id(clean_title);
        let metadata = PrivateChannelMetadata {
            title: clean_title.to_owned(),
            topic: clean_topic.to_owned(),
        };
        let (bundle, _key) = create_private_channel_epoch(
            epoch,
            &channel_id,
            policy,
            &members,
            &metadata,
            &device.signing,
            admin_hash,
        )?;
        self.publish_private_epoch(&path, bundle).await?;
        Ok(PrivateChannelView {
            id: channel_id,
            title: metadata.title,
            topic: metadata.topic,
            channel_epoch: 0,
            history_policy: history_policy_label(policy).to_owned(),
            member_hashes: members.iter().map(|h| hex_encode(h)).collect(),
            can_send: true,
            is_admin: true,
            message_count: 0,
        })
    }

    /// Update private channel membership and/or metadata, rotating to a fresh channel epoch key.
    pub async fn update_private_channel_members(
        &self,
        repo_id: Uuid,
        channel_id: &str,
        member_hashes: &[String],
        title: Option<&str>,
        topic: Option<&str>,
    ) -> Result<PrivateChannelView, DesktopBackendError> {
        let normalized = channel_id.trim().to_ascii_lowercase();
        validate_private_channel_id(&normalized)?;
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
        let (admin_hash, epoch) = require_admin_signer(&state, me, &device)?;
        let ledger = self.project_private_ledger(&state, &feed)?;
        let ch = ledger
            .channels
            .get(&normalized)
            .ok_or_else(|| DesktopBackendError::InvalidArgument("Özel kanal bulunamadı.".into()))?;
        let existing_meta = ch.metadata.as_ref().ok_or_else(|| {
            DesktopBackendError::InvalidArgument("Bu özel kanalın meta verisi çözülemedi.".into())
        })?;
        let next_title = title
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&existing_meta.title);
        let next_topic = topic.map(str::trim).unwrap_or(&existing_meta.topic);
        let next_members = validate_member_list(member_hashes, epoch, admin_hash)?;
        let next_meta = PrivateChannelMetadata {
            title: next_title.to_owned(),
            topic: next_topic.to_owned(),
        };
        let prev_history = match ch.history_policy {
            SocialHistoryPolicy::Full => ch.history_keys(),
            SocialHistoryPolicy::FromJoin => Vec::new(),
        };
        let (bundle, _key) = rotate_private_channel_epoch(
            &ch.latest_bundle,
            &prev_history,
            epoch,
            &next_members,
            &next_meta,
            &device.signing,
            admin_hash,
        )?;
        let next_epoch = bundle.channel_epoch;
        self.publish_private_epoch(&path, bundle).await?;
        Ok(PrivateChannelView {
            id: normalized,
            title: next_meta.title,
            topic: next_meta.topic,
            channel_epoch: next_epoch,
            history_policy: history_policy_label(ch.history_policy).to_owned(),
            member_hashes: next_members.iter().map(|h| hex_encode(h)).collect(),
            can_send: next_members.contains(&me),
            is_admin: true,
            message_count: ch.messages.len(),
        })
    }

    /// List private channels visible to the current device identity.
    pub async fn list_private_channels(
        &self,
        repo_id: Uuid,
    ) -> Result<Vec<PrivateChannelView>, DesktopBackendError> {
        let path = self.resolve_repo_path(repo_id)?;
        let feed = self.feed_for_path(&path).await?;
        let state = load_repo_state(&path)?;
        let me = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        let is_admin = state.current_epoch()?.member_role(&me) == Some(Role::Admin);
        let ledger = self.project_private_ledger(&state, &feed)?;
        let mut views: Vec<_> = ledger
            .channels
            .values()
            .filter(|ch| ch.is_visible())
            .map(|ch| view_from_state(ch, me, is_admin))
            .collect();
        views.sort_by(|a, b| {
            a.title
                .to_lowercase()
                .cmp(&b.title.to_lowercase())
                .then(a.id.cmp(&b.id))
        });
        Ok(views)
    }

    pub(super) async fn read_private_channel_messages(
        &self,
        repo_id: Uuid,
        channel_id: &str,
    ) -> Result<Vec<ChannelMessageView>, DesktopBackendError> {
        let normalized = channel_id.trim().to_ascii_lowercase();
        let path = self.resolve_repo_path(repo_id)?;
        let feed = self.feed_for_path(&path).await?;
        let state = load_repo_state(&path)?;
        let ledger = self.project_private_ledger(&state, &feed)?;
        let Some(ch) = ledger.channels.get(&normalized) else {
            return Ok(Vec::new());
        };
        let profiles = ProfileRegistry::new(&self.data_dir, &state.epochs)
            .and_then(|registry| {
                let _ = registry.merge_restored_snapshot(&path);
                registry.profiles()
            })
            .unwrap_or_default();
        Ok(ch
            .messages
            .iter()
            .map(|m| ChannelMessageView {
                seq: m.seq,
                epoch: m.channel_epoch,
                channel: m.channel_id.clone(),
                kind: if m.attachments.is_empty() {
                    "private_message".to_owned()
                } else {
                    "private_attachment".to_owned()
                },
                author_hint: profiles
                    .get(&m.author_pubkey_hash)
                    .map_or_else(|| m.author_display_hint.clone(), |p| p.display_name.clone()),
                author_pubkey_hash: hex_encode(&m.author_pubkey_hash),
                created_at_unix: m.created_at_unix,
                message: m.message.clone(),
                commit_oid: None,
                file_path: None,
                line_range: None,
                review_status: None,
                verified: true,
                event_hash_short: hex_encode(&m.event_hash[..8]),
                message_id: hex_encode(&m.event_hash),
                marks: MessageMarks::default(),
                mentions: Vec::new(),
                generation: 0,
                retracted: false,
                can_edit: false,
                can_retract: false,
                is_reply: false,
                reply_to: None,
                hidden: false,
                can_moderate: false,
                inline_commit_refs: Vec::new(),
                attachments: m
                    .attachments
                    .iter()
                    .map(attachments::attachment_view_from_meta)
                    .collect(),
            })
            .collect())
    }

    pub(super) async fn send_private_channel_message(
        &self,
        repo_path: &Path,
        channel_id: &str,
        message: &str,
    ) -> Result<u64, DesktopBackendError> {
        let normalized = channel_id.trim().to_ascii_lowercase();
        validate_private_channel_id(&normalized)?;
        let feed = self.feed_for_path(repo_path).await?;
        let state = load_repo_state(repo_path)?;
        let me = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        let ledger = self.project_private_ledger(&state, &feed)?;
        let ch = ledger.channels.get(&normalized).ok_or_else(|| {
            DesktopBackendError::InvalidArgument(
                "Bu özel kanala erişiminiz yok veya kanal bulunamadı.".into(),
            )
        })?;
        if !ch.can_send(&me) {
            return Err(DesktopBackendError::InvalidArgument(
                "Bu özel kanala mesaj gönderme yetkiniz yok.".into(),
            ));
        }
        let key = ch.keys.get(&ch.current_epoch).ok_or_else(|| {
            DesktopBackendError::InvalidArgument("Güncel özel kanal anahtarı bulunamadı.".into())
        })?;
        let display_hint = LocalStore::new(&self.data_dir)
            .load_member_profile_draft(state.repo_id, &me)
            .ok()
            .flatten()
            .map(|d| d.display_name)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| hex_encode(&me[..4]));
        let payload = PrivateChannelMessagePayload {
            channel_id: normalized.clone(),
            channel_epoch: ch.current_epoch,
            author_display_hint: display_hint,
            created_at_unix: chrono::Utc::now().timestamp(),
            message: message.to_owned(),
        };
        let plaintext = Zeroizing::new(
            postcard::to_stdvec(&payload)
                .map_err(|e| DesktopBackendError::InvalidArgument(e.to_string()))?,
        );
        let sealed = seal_private_channel_message(state.repo_id, &normalized, key, &plaintext)?;
        self.publish_private_message(repo_path, normalized, ch.current_epoch, sealed)
            .await
    }

    /// Rotate every private channel that included `removed_member` after a project-level
    /// removal or accepted leave request.
    pub(super) async fn rotate_private_channels_after_removal(
        &self,
        repo_path: &Path,
        removed_member: [u8; 32],
    ) -> Result<(), DesktopBackendError> {
        let feed = self.feed_for_path(repo_path).await?;
        let state = load_repo_state(repo_path)?;
        let me = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        let device = self
            .vault
            .load_device_identity()?
            .ok_or(CoreError::IdentityNotInitialized)?;
        let (admin_hash, epoch) = require_admin_signer(&state, me, &device)?;
        let ledger = self.project_private_ledger(&state, &feed)?;
        for ch in ledger.channels.values() {
            if !ch.members.contains(&removed_member) {
                continue;
            }
            let Some(meta) = ch.metadata.as_ref() else {
                continue;
            };
            let mut next_members: Vec<[u8; 32]> = ch
                .members
                .iter()
                .copied()
                .filter(|m| *m != removed_member && epoch.member_role(m).is_some())
                .collect();
            if !next_members
                .iter()
                .any(|m| epoch.member_role(m) == Some(Role::Admin))
            {
                next_members.push(admin_hash);
            }
            let prev_history = match ch.history_policy {
                SocialHistoryPolicy::Full => ch.history_keys(),
                SocialHistoryPolicy::FromJoin => Vec::new(),
            };
            let (bundle, _key) = rotate_private_channel_epoch(
                &ch.latest_bundle,
                &prev_history,
                epoch,
                &next_members,
                meta,
                &device.signing,
                admin_hash,
            )?;
            self.publish_private_epoch(repo_path, bundle).await?;
        }
        Ok(())
    }
}
