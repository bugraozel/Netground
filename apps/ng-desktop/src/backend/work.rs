use super::*;

const PREFIX: &str = "ng:work:v1:";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkDraft {
    pub title: String,
    pub description: String,
    pub member: Option<String>,
    pub label: Option<Uuid>,
    pub commit: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WorkStatus {
    Todo,
    Doing,
    Done,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum WorkChange {
    Create(WorkDraft),
    Move {
        id: String,
        revision: String,
        status: WorkStatus,
    },
}

#[derive(Debug, Serialize)]
pub struct WorkCard {
    pub id: String,
    pub revision: String,
    pub draft: WorkDraft,
    pub status: WorkStatus,
    pub author: String,
}

impl WorkDraft {
    fn valid(&self) -> bool {
        !self.title.trim().is_empty()
            && self.title.chars().count() <= 100
            && self.description.chars().count() <= 1000
            && !self.title.chars().any(char::is_control)
            && !self
                .title
                .chars()
                .chain(self.description.chars())
                .any(|c| matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}'))
            && !(self.member.is_some() && self.label.is_some())
            && self.member.as_ref().is_none_or(|s| parse_hex_32(s).is_ok())
            && self.commit.as_ref().is_none_or(|s| {
                matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit())
            })
    }
}

// Follow one deterministic chain per visible creation. Never use sender clocks,
// assume transport order, or copy the card body into a later epoch.
fn cards(state: &LocalRepoState, feed: &[ng_core::DecryptedFeedItem]) -> Vec<WorkCard> {
    let mut result = Vec::new();
    let mut edges = BTreeMap::new();
    for item in feed {
        let SocialEventKind::ChatNote { message, mentions } = &item.payload.kind else {
            continue;
        };
        let [tag] = mentions.as_slice() else { continue };
        let Some(raw) = tag.strip_prefix(PREFIX) else {
            continue;
        };
        if raw.len() > 8192 || message != "[#genel] [work]" {
            continue;
        }
        let Some(epoch) = state.epochs.iter().find(|e| e.epoch == item.epoch) else {
            continue;
        };
        if !epoch
            .member_role(&item.author_pubkey_hash)
            .is_some_and(Role::can_write)
        {
            continue;
        }
        let hash = hex_encode(&item.event_hash);
        match serde_json::from_str::<WorkChange>(raw) {
            Ok(WorkChange::Create(draft)) if draft.valid() => {
                if let Some(member) = &draft.member {
                    let Ok(key) = parse_hex_32(member) else {
                        continue;
                    };
                    if epoch.member_role(&key).is_none() {
                        continue;
                    }
                }
                result.push((
                    item.epoch,
                    WorkCard {
                        id: hash.clone(),
                        revision: hash,
                        draft,
                        status: WorkStatus::Todo,
                        author: hex_encode(&item.author_pubkey_hash),
                    },
                ));
            }
            Ok(WorkChange::Move {
                id,
                revision,
                status,
            }) if parse_hex_32(&id).is_ok() && parse_hex_32(&revision).is_ok() => {
                let key = (id, revision);
                let version = (item.epoch, hash);
                if edges.get(&key).is_none_or(|(v, _)| &version > v) {
                    edges.insert(key, (version, status));
                }
            }
            _ => {}
        }
    }
    for (epoch, card) in &mut result {
        while let Some(((next, rev), status)) =
            edges.remove(&(card.id.clone(), card.revision.clone()))
        {
            if next < *epoch {
                break;
            }
            *epoch = next;
            card.revision = rev;
            card.status = status;
        }
    }
    result.into_iter().map(|(_, c)| c).collect()
}

impl DesktopBackend {
    pub async fn list_work(&self, id: Uuid) -> Result<Vec<WorkCard>, DesktopBackendError> {
        self.require_conversation_access(id)?;
        let path = self.resolve_repo_path(id)?;
        let feed = self.feed_for_path(&path).await?;
        Ok(cards(&load_repo_state(&path)?, &feed))
    }
    pub async fn change_work(
        &self,
        id: Uuid,
        change: WorkChange,
    ) -> Result<u64, DesktopBackendError> {
        let _lock = self.channel_write.lock().await;
        self.require_conversation_access(id)?;
        let path = self.resolve_repo_path(id)?;
        self.require_open_chat_channel(&path, "genel").await?;
        let feed = self.feed_for_path(&path).await?;
        let state = load_repo_state(&path)?;
        let epoch = state.current_epoch()?;
        let me = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        let denied = || DesktopBackendError::InvalidArgument("Invalid or stale work card".into());
        if !epoch.member_role(&me).is_some_and(Role::can_write) {
            return Err(denied());
        }
        match &change {
            WorkChange::Create(draft) => {
                if !draft.valid() {
                    return Err(denied());
                }
                if let Some(member) = &draft.member {
                    if epoch.member_role(&parse_hex_32(member)?).is_none() {
                        return Err(denied());
                    }
                }
                if let Some(label) = draft.label {
                    if !TaskLabels::from_feed(&feed).labels().any(|l| l.id == label) {
                        return Err(denied());
                    }
                }
                if let Some(commit) = &draft.commit {
                    let repo = gix::open(&path).map_err(|_| denied())?;
                    let oid = ObjectId::from_hex(commit.as_bytes()).map_err(|_| denied())?;
                    if oid.kind() != repo.object_hash() || repo.find_commit(oid).is_err() {
                        return Err(denied());
                    }
                }
            }
            WorkChange::Move {
                id,
                revision,
                status,
            } => {
                if !cards(&state, &feed)
                    .iter()
                    .any(|c| c.id == *id && c.revision == *revision && c.status != *status)
                {
                    return Err(denied());
                }
            }
        }
        let raw = serde_json::to_string(&change).map_err(|_| denied())?;
        if raw.len() > 8192 {
            return Err(denied());
        }
        Box::pin(self.send_tagged(&path, "genel", "[work]", vec![format!("{PREFIX}{raw}")])).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ng_crypto::{create_initial_epoch, DeviceIdentity, RepoPolicy, UserRootIdentity};

    fn make_state() -> (LocalRepoState, [u8; 32]) {
        let root = UserRootIdentity::generate();
        let device = DeviceIdentity::generate();
        let repo_id = Uuid::new_v4();
        let (epoch0, _, _) =
            create_initial_epoch(repo_id, &root, &device, RepoPolicy::default()).unwrap();
        let mut epoch1 = epoch0.clone();
        epoch1.epoch = 1;
        let state = LocalRepoState {
            repo_id,
            repo_name: "Work".into(),
            epochs: vec![epoch0, epoch1],
            pin: ng_sync::LocalStatePin::new(repo_id),
            known_oids: Default::default(),
            latest_manifest: None,
            social_events: Vec::new(),
            sync_mode: ng_core::RepoSyncMode::P2p,
        };
        (state, root.pubkey_hash())
    }

    fn note_item(
        seq: u64,
        epoch: u64,
        event_hash: [u8; 32],
        author: [u8; 32],
        created_at_unix: i64,
        change: &WorkChange,
    ) -> ng_core::DecryptedFeedItem {
        let raw = serde_json::to_string(change).unwrap();
        ng_core::DecryptedFeedItem {
            seq,
            epoch,
            event_hash,
            author_pubkey_hash: author,
            payload: ng_social::SocialEventPayload {
                author_display_hint: String::new(),
                created_at_unix,
                kind: SocialEventKind::ChatNote {
                    message: "[#genel] [work]".into(),
                    mentions: vec![format!("{PREFIX}{raw}")],
                },
            },
        }
    }

    #[test]
    fn concurrent_moves_converge_regardless_of_order_or_clock() {
        let (state, author) = make_state();
        let create_hash = [0x11; 32];
        let create_id = hex_encode(&create_hash);
        let create = note_item(
            1,
            0,
            create_hash,
            author,
            100,
            &WorkChange::Create(WorkDraft {
                title: "Sync".into(),
                description: "Converge".into(),
                member: None,
                label: None,
                commit: None,
            }),
        );

        // Same-epoch tie broken strictly by event_hash, ignoring created_at_unix.
        let move_low = note_item(
            2,
            0,
            [0x22; 32],
            author,
            9_999,
            &WorkChange::Move {
                id: create_id.clone(),
                revision: create_id.clone(),
                status: WorkStatus::Done,
            },
        );
        let move_high = note_item(
            3,
            0,
            [0x33; 32],
            author,
            1,
            &WorkChange::Move {
                id: create_id.clone(),
                revision: create_id.clone(),
                status: WorkStatus::Doing,
            },
        );
        let ab = cards(
            &state,
            &[create.clone(), move_low.clone(), move_high.clone()],
        );
        let ba = cards(
            &state,
            &[create.clone(), move_high.clone(), move_low.clone()],
        );
        assert_eq!(ab.len(), 1);
        assert_eq!(ba.len(), 1);
        assert_eq!(ab[0].revision, hex_encode(&[0x33; 32]));
        assert_eq!(ab[0].status, WorkStatus::Doing);
        assert_eq!(ba[0].revision, ab[0].revision);
        assert_eq!(ba[0].status, ab[0].status);

        // Cross-epoch tie broken by higher epoch even with lower event_hash and earlier clock.
        let move_next_epoch = note_item(
            4,
            1,
            [0x01; 32],
            author,
            0,
            &WorkChange::Move {
                id: create_id.clone(),
                revision: create_id,
                status: WorkStatus::Done,
            },
        );
        let fwd = cards(
            &state,
            &[create.clone(), move_high.clone(), move_next_epoch.clone()],
        );
        let rev = cards(&state, &[move_next_epoch, move_high, create]);
        assert_eq!(fwd[0].revision, hex_encode(&[0x01; 32]));
        assert_eq!(fwd[0].status, WorkStatus::Done);
        assert_eq!(rev[0].revision, fwd[0].revision);
        assert_eq!(rev[0].status, fwd[0].status);
    }

    #[test]
    fn wire_format_is_older_reader_chat_note_and_orphan_move_is_ignored() {
        let (state, author) = make_state();
        let missing_id = hex_encode(&[0xaa; 32]);
        let orphan = note_item(
            1,
            0,
            [0xbb; 32],
            author,
            100,
            &WorkChange::Move {
                id: missing_id.clone(),
                revision: missing_id,
                status: WorkStatus::Done,
            },
        );
        match &orphan.payload.kind {
            SocialEventKind::ChatNote { message, mentions } => {
                assert_eq!(message, "[#genel] [work]");
                assert_eq!(mentions.len(), 1);
                assert!(mentions[0].starts_with(PREFIX));
            }
            other => panic!("expected older-reader ChatNote fallback, got {other:?}"),
        }
        assert!(cards(&state, &[orphan]).is_empty());
    }
}
