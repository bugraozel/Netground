use super::*;

const PREFIX: &str = "ng:mark:v1:";
fn supported(kind: &str) -> bool {
    matches!(kind, "pin" | "resolved" | "👍" | "❤️" | "🎉" | "👀")
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MessageMarks {
    pub pinned: bool,
    pub resolved: bool,
    pub reactions: BTreeMap<String, usize>,
    pub mine: BTreeSet<String>,
}

// A pin is shared by moderators. Each reaction belongs to one verified author.
// Never accept a client-provided actor, role or count.
type Key = (String, String, String, Option<[u8; 32]>);
type Version = (u64, u64, [u8; 32]);
#[derive(Default)]
pub(super) struct Index(BTreeMap<Key, (Version, bool)>);

impl Index {
    pub(super) fn read(state: &LocalRepoState, feed: &[ng_core::DecryptedFeedItem]) -> Self {
        let mut index = Self::default();
        let reviews: BTreeMap<_, _> = feed
            .iter()
            .filter(|item| matches!(item.payload.kind, SocialEventKind::ReviewComment { .. }))
            .map(|item| (hex_encode(&item.event_hash), item.author_pubkey_hash))
            .collect();
        for item in feed {
            let SocialEventKind::ChatNote { message, mentions } = &item.payload.kind else {
                continue;
            };
            let [tag] = mentions.as_slice() else { continue };
            let Some(payload) = tag.strip_prefix(PREFIX) else {
                continue;
            };
            let mut fields = payload.split(':');
            let (Some(target), Some(kind), Some(version), Some(flag), None) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            ) else {
                continue;
            };
            let Ok(generation) = version.parse::<u64>() else {
                continue;
            };
            if !supported(kind)
                || generation == 0
                || !matches!(flag, "0" | "1")
                || parse_hex_32(target).is_err()
            {
                continue;
            }
            let Some(role) = state
                .epochs
                .iter()
                .find(|e| e.epoch == item.epoch)
                .and_then(|e| e.member_role(&item.author_pubkey_hash))
            else {
                continue;
            };
            if !role.can_write() || (kind == "pin" && !role.can_moderate()) {
                continue;
            }
            let (channel, _) = parse_channel_prefix(message);
            if kind == "resolved"
                && (channel != "genel"
                    || !reviews.get(target).is_some_and(|author| {
                        *author == item.author_pubkey_hash || role.can_moderate()
                    }))
            {
                continue;
            }
            let actor = (!matches!(kind, "pin" | "resolved")).then_some(item.author_pubkey_hash);
            let key = (channel, target.into(), kind.into(), actor);
            let version = (item.epoch, generation, item.event_hash);
            if index.0.get(&key).is_none_or(|(prior, _)| version > *prior) {
                index.0.insert(key, (version, flag == "1"));
            }
        }
        index
    }

    pub(super) fn apply(&self, messages: &mut [ChannelMessageView], me: [u8; 32]) {
        for m in messages
            .iter_mut()
            .filter(|m| m.kind == "review_comment" && !m.hidden && !m.retracted)
        {
            let key = (
                m.channel.clone(),
                m.message_id.clone(),
                "resolved".to_owned(),
                None,
            );
            m.marks.resolved = self.0.get(&key).is_some_and(|(_, enabled)| *enabled);
        }
        let mut visible: BTreeMap<_, _> = messages
            .iter_mut()
            .filter(|m| m.kind == "chat_note" && !m.hidden && !m.retracted)
            .map(|m| ((m.channel.clone(), m.message_id.clone()), &mut m.marks))
            .collect();
        for ((channel, id, kind, actor), (_, enabled)) in &self.0 {
            if !enabled {
                continue;
            }
            let Some(marks) = visible.get_mut(&(channel.clone(), id.clone())) else {
                continue;
            };
            if kind == "resolved" {
                continue;
            }
            if let Some(author) = actor {
                *marks.reactions.entry(kind.clone()).or_default() += 1;
                if *author == me {
                    marks.mine.insert(kind.clone());
                }
            } else {
                marks.pinned = true;
            }
        }
    }
}

impl DesktopBackend {
    pub async fn set_message_mark(
        &self,
        repo_id: Uuid,
        channel: &str,
        target: &str,
        kind: &str,
        enabled: bool,
    ) -> Result<u64, DesktopBackendError> {
        let channel = normalize_channel_name(channel)?;
        let _lock = self.channel_write.lock().await;
        let path = self.resolve_repo_path(repo_id)?;
        let denied = || DesktopBackendError::InvalidArgument("Invalid message action".into());
        if !supported(kind) {
            return Err(denied());
        }
        self.require_open_chat_channel(&path, &channel).await?;
        let state = load_repo_state(&path)?;
        let me = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        let epoch = state.current_epoch()?;
        let role = epoch.member_role(&me).ok_or_else(denied)?;
        if !role.can_write() || (kind == "pin" && !role.can_moderate()) {
            return Err(denied());
        }
        self.require_conversation_access(repo_id)?;
        let items = self.feed_for_path(&path).await?;
        let index = Index::read(&state, &items);
        if !self
            .project_messages(&path, &state, items, &index, Some(&channel))?
            .iter()
            .any(|m| {
                m.message_id == target
                    && !m.hidden
                    && !m.retracted
                    && if kind == "resolved" {
                        m.kind == "review_comment"
                            && (m.author_pubkey_hash == hex_encode(&me) || role.can_moderate())
                    } else {
                        m.kind == "chat_note"
                    }
            })
        {
            return Err(denied());
        }
        let key = (
            channel.clone(),
            target.into(),
            kind.into(),
            (!matches!(kind, "pin" | "resolved")).then_some(me),
        );
        let last = index
            .0
            .get(&key)
            .filter(|((e, _, _), _)| *e == epoch.epoch)
            .map_or(0, |((_, v, _), _)| *v);
        let next = last.checked_add(1).ok_or_else(denied)?;
        let tag = format!("{PREFIX}{target}:{kind}:{next}:{}", u8::from(enabled));
        Box::pin(self.send_tagged(&path, &channel, "[reaction]", vec![tag])).await
    }
}
