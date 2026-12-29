//! Verified private channel ledger projected from admin-signed `ChannelEpochBundle`s and
//! sealed `PrivateChannelMessage` envelopes.

use std::collections::{BTreeMap, BTreeSet};

use ng_crypto::{
    open_private_channel_message, open_private_channel_metadata, unwrap_channel_epoch_keys,
    verify_channel_epoch_bundle, AttachmentMeta, ChannelEpochBundle, ChannelEpochKey, EpochBundle,
    HybridKemKeypair, PrivateChannelMetadata, Role, SocialHistoryPolicy,
    MAX_ATTACHMENTS_PER_MESSAGE,
};
use ng_social::{PrivateChannelAttachmentPayload, PrivateChannelMessagePayload, SocialEventKind};
use uuid::Uuid;

use crate::DecryptedFeedItem;

/// A decrypted, authenticated message belonging to a private channel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedPrivateMessage {
    pub event_hash: [u8; 32],
    pub seq: u64,
    pub project_epoch: u64,
    pub channel_id: String,
    pub channel_epoch: u64,
    pub author_pubkey_hash: [u8; 32],
    pub author_display_hint: String,
    pub created_at_unix: i64,
    pub message: String,
    pub attachments: Vec<AttachmentMeta>,
}

/// Verified projected state of a single cryptographically isolated private channel.
#[derive(Clone, Debug)]
pub struct PrivateChannelState {
    pub channel_id: String,
    pub latest_bundle: ChannelEpochBundle,
    pub bundles: Vec<ChannelEpochBundle>,
    pub metadata: Option<PrivateChannelMetadata>,
    pub history_policy: SocialHistoryPolicy,
    pub current_epoch: u64,
    pub members: BTreeSet<[u8; 32]>,
    pub keys: BTreeMap<u64, ChannelEpochKey>,
    pub can_decrypt_latest: bool,
    pub messages: Vec<DecryptedPrivateMessage>,
}

impl PrivateChannelState {
    /// Returns true when the given member still holds write access in the latest verified epoch
    /// and the caller can unwrap the latest epoch key.
    pub fn can_send(&self, viewer_pubkey_hash: &[u8; 32]) -> bool {
        self.can_decrypt_latest && self.members.contains(viewer_pubkey_hash)
    }

    /// Returns true when the caller can read metadata or any historical epoch of this channel.
    pub fn is_visible(&self) -> bool {
        self.metadata.is_some()
    }

    /// History keys ordered by ascending channel epoch (used when rotating `Full` channels).
    pub fn history_keys(&self) -> Vec<ChannelEpochKey> {
        self.keys.values().cloned().collect()
    }
}

/// Deterministically reconstructed ledger of verified private channels and messages.
#[derive(Clone, Debug, Default)]
pub struct PrivateChannelLedger {
    pub channels: BTreeMap<String, PrivateChannelState>,
}

fn find_project_epoch(epochs: &[EpochBundle], target: u64) -> Option<&EpochBundle> {
    epochs.iter().find(|e| e.epoch == target)
}

fn author_is_admin(epochs: &[EpochBundle], epoch_num: u64, author: &[u8; 32]) -> bool {
    find_project_epoch(epochs, epoch_num)
        .and_then(|e| e.member_role(author))
        .is_some_and(|role| role == Role::Admin)
}

fn author_can_write(epochs: &[EpochBundle], epoch_num: u64, author: &[u8; 32]) -> bool {
    find_project_epoch(epochs, epoch_num)
        .and_then(|e| e.member_role(author))
        .is_some_and(Role::can_write)
}

fn unwrap_with_any_kem(
    bundle: &ChannelEpochBundle,
    member_kems: &[&HybridKemKeypair],
) -> Option<(ChannelEpochKey, Vec<ChannelEpochKey>)> {
    for kem in member_kems {
        if let Ok(result) = unwrap_channel_epoch_keys(bundle, kem) {
            return Some(result);
        }
    }
    None
}

impl PrivateChannelLedger {
    /// Reconstruct verified private channels and decrypt authorized messages from `items`.
    ///
    /// - Forged, non-admin, mis-chained, or mismatched-repo epoch bundles are ignored.
    /// - Private channel keys are unwrapped using any matching keypair in `member_kems`
    ///   (device KEM and/or offline recovery KEM).
    /// - Messages are anti-backdating checked: if a later channel epoch bundle rotated at an
    ///   earlier project epoch than `item.epoch`, messages claiming the stale channel epoch
    ///   are rejected.
    /// - Inner `PrivateChannelMessagePayload` `channel_id` and `channel_epoch` must exactly
    ///   match the outer event envelope.
    pub fn from_feed(
        repo_id: Uuid,
        epochs: &[EpochBundle],
        items: &[DecryptedFeedItem],
        member_kems: &[&HybridKemKeypair],
    ) -> Self {
        let mut ordered: Vec<&DecryptedFeedItem> = items.iter().collect();
        ordered.sort_by_key(|item| (item.epoch, item.seq, item.event_hash));

        // 1. Collect candidate admin-signed ChannelEpochBundles per channel_id.
        let mut candidates: BTreeMap<String, Vec<ChannelEpochBundle>> = BTreeMap::new();
        for item in &ordered {
            if !author_is_admin(epochs, item.epoch, &item.author_pubkey_hash) {
                continue;
            }
            match &item.payload.kind {
                SocialEventKind::PrivateChannelEpoch { bundle } => {
                    if bundle.repo_id == repo_id {
                        candidates
                            .entry(bundle.channel_id.clone())
                            .or_default()
                            .push((**bundle).clone());
                    }
                }
                SocialEventKind::PrivateChannelCarry { bundles } => {
                    for bundle in bundles {
                        if bundle.repo_id == repo_id {
                            candidates
                                .entry(bundle.channel_id.clone())
                                .or_default()
                                .push(bundle.clone());
                        }
                    }
                }
                _ => {}
            }
        }

        // 2. Verify hash-chained bundles and unwrap authorized keys.
        let mut ledger = Self::default();
        for (channel_id, mut raw_bundles) in candidates {
            raw_bundles.sort_by_key(|b| (b.channel_epoch, b.transition_hash()));
            raw_bundles.dedup_by_key(|b| b.transition_hash());

            let mut verified_chain: Vec<ChannelEpochBundle> = Vec::new();
            for candidate in raw_bundles {
                let Some(project_epoch) = find_project_epoch(epochs, candidate.project_epoch_ref)
                else {
                    continue;
                };
                if verified_chain.is_empty() {
                    if candidate.channel_epoch == 0
                        && verify_channel_epoch_bundle(&candidate, None, project_epoch).is_ok()
                    {
                        verified_chain.push(candidate);
                    }
                    continue;
                }
                let prev = verified_chain.last().expect("non-empty chain");
                if candidate.channel_epoch == prev.channel_epoch.saturating_add(1)
                    && verify_channel_epoch_bundle(&candidate, Some(prev), project_epoch).is_ok()
                {
                    verified_chain.push(candidate);
                }
            }

            let Some(latest_bundle) = verified_chain.last().cloned() else {
                continue;
            };

            let mut keys: BTreeMap<u64, ChannelEpochKey> = BTreeMap::new();
            let mut metadata: Option<PrivateChannelMetadata> = None;
            let mut can_decrypt_latest = false;

            for bundle in &verified_chain {
                if let Some((key, history)) = unwrap_with_any_kem(bundle, member_kems) {
                    if let Ok(meta) = open_private_channel_metadata(bundle, &key) {
                        metadata = Some(meta);
                    }
                    if bundle.channel_epoch == latest_bundle.channel_epoch {
                        can_decrypt_latest = true;
                    }
                    for hist_key in history {
                        keys.entry(hist_key.channel_epoch).or_insert(hist_key);
                    }
                    keys.insert(key.channel_epoch, key);
                }
            }

            // If we got history keys from a newer Full bundle, also try decrypting metadata on
            // the latest epoch if not yet populated.
            if metadata.is_none() {
                if let Some(key) = keys.get(&latest_bundle.channel_epoch) {
                    if let Ok(meta) = open_private_channel_metadata(&latest_bundle, key) {
                        metadata = Some(meta);
                        can_decrypt_latest = true;
                    }
                }
            }

            let members: BTreeSet<[u8; 32]> = latest_bundle.members.iter().copied().collect();
            let current_epoch = latest_bundle.channel_epoch;
            let history_policy = latest_bundle.history_policy;

            ledger.channels.insert(
                channel_id.clone(),
                PrivateChannelState {
                    channel_id,
                    latest_bundle,
                    bundles: verified_chain,
                    metadata,
                    history_policy,
                    current_epoch,
                    members,
                    keys,
                    can_decrypt_latest,
                    messages: Vec::new(),
                },
            );
        }

        // 3. Decrypt authorized messages and attachments with membership & anti-backdating enforcement.
        for item in ordered {
            let (channel_id, channel_epoch, sealed, is_attachment) = match &item.payload.kind {
                SocialEventKind::PrivateChannelMessage {
                    channel_id,
                    channel_epoch,
                    sealed,
                } => (channel_id, *channel_epoch, sealed, false),
                SocialEventKind::PrivateChannelAttachment {
                    channel_id,
                    channel_epoch,
                    sealed,
                } => (channel_id, *channel_epoch, sealed, true),
                _ => continue,
            };
            if !author_can_write(epochs, item.epoch, &item.author_pubkey_hash) {
                continue;
            }
            let Some(channel) = ledger.channels.get_mut(channel_id) else {
                continue;
            };
            let Some(bundle) = channel
                .bundles
                .iter()
                .find(|b| b.channel_epoch == channel_epoch)
            else {
                continue;
            };
            if !bundle.members.contains(&item.author_pubkey_hash) {
                continue;
            }
            // Reject stale channel_epoch claims made after a newer channel epoch rotated on a
            // strictly earlier project epoch.
            let stale_after_rotation = channel.bundles.iter().any(|later| {
                later.channel_epoch > channel_epoch && later.project_epoch_ref < item.epoch
            });
            if stale_after_rotation {
                continue;
            }
            // Reject claims referencing a channel epoch that didn't exist yet in that project epoch.
            if item.epoch < bundle.project_epoch_ref {
                continue;
            }
            let Some(key) = channel.keys.get(&channel_epoch) else {
                continue;
            };
            let Ok(plaintext) = open_private_channel_message(repo_id, channel_id, key, sealed)
            else {
                continue;
            };
            if is_attachment {
                let Ok(payload) =
                    postcard::from_bytes::<PrivateChannelAttachmentPayload>(&plaintext)
                else {
                    continue;
                };
                if payload.channel_id != *channel_id
                    || payload.channel_epoch != channel_epoch
                    || payload.attachments.is_empty()
                    || payload.attachments.len() > MAX_ATTACHMENTS_PER_MESSAGE
                    || payload
                        .attachments
                        .iter()
                        .any(|att| att.channel_id != *channel_id)
                {
                    continue;
                }
                channel.messages.push(DecryptedPrivateMessage {
                    event_hash: item.event_hash,
                    seq: item.seq,
                    project_epoch: item.epoch,
                    channel_id: payload.channel_id,
                    channel_epoch: payload.channel_epoch,
                    author_pubkey_hash: item.author_pubkey_hash,
                    author_display_hint: payload.author_display_hint,
                    created_at_unix: payload.created_at_unix,
                    message: payload.caption,
                    attachments: payload.attachments,
                });
            } else {
                let Ok(payload) = postcard::from_bytes::<PrivateChannelMessagePayload>(&plaintext)
                else {
                    continue;
                };
                if payload.channel_id != *channel_id || payload.channel_epoch != channel_epoch {
                    continue;
                }
                channel.messages.push(DecryptedPrivateMessage {
                    event_hash: item.event_hash,
                    seq: item.seq,
                    project_epoch: item.epoch,
                    channel_id: payload.channel_id,
                    channel_epoch: payload.channel_epoch,
                    author_pubkey_hash: item.author_pubkey_hash,
                    author_display_hint: payload.author_display_hint,
                    created_at_unix: payload.created_at_unix,
                    message: payload.message,
                    attachments: Vec::new(),
                });
            }
        }

        ledger
    }

    /// All verified bundles across all private channels, sorted deterministically for `FromJoin`
    /// carry snapshots (contains zero plaintext because metadata and keys stay wrapped/encrypted).
    pub fn carry_bundles(&self) -> Vec<ChannelEpochBundle> {
        let mut out = Vec::new();
        for ch in self.channels.values() {
            out.extend(ch.bundles.iter().cloned());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ng_crypto::{
        create_initial_epoch, create_private_channel_epoch, rotate_epoch,
        rotate_private_channel_epoch, seal_private_channel_message, DeviceIdentity, MemberEntry,
        RepoPolicy, UserRootIdentity,
    };

    fn fake_item(
        epoch: u64,
        seq: u64,
        author: [u8; 32],
        kind: SocialEventKind,
    ) -> DecryptedFeedItem {
        let mut event_hash = [0u8; 32];
        event_hash[0..8].copy_from_slice(&epoch.to_be_bytes());
        event_hash[8..16].copy_from_slice(&seq.to_be_bytes());
        DecryptedFeedItem {
            event_hash,
            epoch,
            seq,
            author_pubkey_hash: author,
            payload: ng_social::SocialEventPayload {
                author_display_hint: "test".into(),
                created_at_unix: 1_767_000_000 + seq as i64,
                kind,
            },
        }
    }

    #[test]
    fn ledger_enforces_from_join_anti_backdating_and_inner_channel_binding() {
        let admin = UserRootIdentity::generate();
        let admin_dev = DeviceIdentity::generate();
        let bob = UserRootIdentity::generate();
        let bob_dev = DeviceIdentity::generate();
        let carol = UserRootIdentity::generate();
        let carol_dev = DeviceIdentity::generate();
        let repo_id = Uuid::new_v4();
        let policy = RepoPolicy::default();

        let (e0, vcs0, soc0) = create_initial_epoch(repo_id, &admin, &admin_dev, policy).unwrap();
        let (e1, vcs1, soc1) = rotate_epoch(
            &e0,
            std::slice::from_ref(&vcs0),
            std::slice::from_ref(&soc0),
            vec![
                MemberEntry::from_identities(&admin, &admin_dev, Role::Admin),
                MemberEntry::from_identities(&bob, &bob_dev, Role::Member),
                MemberEntry::from_identities(&carol, &carol_dev, Role::Member),
            ],
            policy,
            &admin.signing,
            admin.pubkey_hash(),
            &[],
        )
        .unwrap();
        let (e2, _vcs2, _soc2) = rotate_epoch(
            &e1,
            &[vcs0, vcs1],
            &[soc0, soc1],
            vec![
                MemberEntry::from_identities(&admin, &admin_dev, Role::Admin),
                MemberEntry::from_identities(&bob, &bob_dev, Role::Member),
                MemberEntry::from_identities(&carol, &carol_dev, Role::Member),
            ],
            policy,
            &admin.signing,
            admin.pubkey_hash(),
            &[],
        )
        .unwrap();
        let epochs = vec![e0, e1.clone(), e2.clone()];

        let meta0 = PrivateChannelMetadata {
            title: "Gizli".into(),
            topic: "Çekirdek".into(),
        };
        let (cb0, ck0) = create_private_channel_epoch(
            &e1,
            "priv-core",
            SocialHistoryPolicy::FromJoin,
            &[admin.pubkey_hash(), bob.pubkey_hash()],
            &meta0,
            &admin.signing,
            admin.pubkey_hash(),
        )
        .unwrap();
        let m0 = PrivateChannelMessagePayload {
            channel_id: "priv-core".into(),
            channel_epoch: 0,
            author_display_hint: "admin".into(),
            created_at_unix: 1_767_000_001,
            message: "eski-mesaj".into(),
        };
        let sealed0 = seal_private_channel_message(
            repo_id,
            "priv-core",
            &ck0,
            &postcard::to_stdvec(&m0).unwrap(),
        )
        .unwrap();

        // Rotate at project epoch 1 to remove bob and add carol.
        let (cb1, ck1) = rotate_private_channel_epoch(
            &cb0,
            &[],
            &e1,
            &[admin.pubkey_hash(), carol.pubkey_hash()],
            &meta0,
            &admin.signing,
            admin.pubkey_hash(),
        )
        .unwrap();
        let m1 = PrivateChannelMessagePayload {
            channel_id: "priv-core".into(),
            channel_epoch: 1,
            author_display_hint: "admin".into(),
            created_at_unix: 1_767_000_002,
            message: "yeni-mesaj".into(),
        };
        let sealed1 = seal_private_channel_message(
            repo_id,
            "priv-core",
            &ck1,
            &postcard::to_stdvec(&m1).unwrap(),
        )
        .unwrap();

        // Forged backdated message from Bob in project epoch 2 claiming channel_epoch 0.
        let backdated_payload = PrivateChannelMessagePayload {
            channel_id: "priv-core".into(),
            channel_epoch: 0,
            author_display_hint: "bob".into(),
            created_at_unix: 1_767_000_003,
            message: "backdated".into(),
        };
        let backdated_sealed = seal_private_channel_message(
            repo_id,
            "priv-core",
            &ck0,
            &postcard::to_stdvec(&backdated_payload).unwrap(),
        )
        .unwrap();

        let items = vec![
            fake_item(
                1,
                1,
                admin.pubkey_hash(),
                SocialEventKind::PrivateChannelEpoch {
                    bundle: Box::new(cb0),
                },
            ),
            fake_item(
                1,
                2,
                admin.pubkey_hash(),
                SocialEventKind::PrivateChannelMessage {
                    channel_id: "priv-core".into(),
                    channel_epoch: 0,
                    sealed: sealed0,
                },
            ),
            fake_item(
                1,
                3,
                admin.pubkey_hash(),
                SocialEventKind::PrivateChannelEpoch {
                    bundle: Box::new(cb1),
                },
            ),
            fake_item(
                1,
                4,
                admin.pubkey_hash(),
                SocialEventKind::PrivateChannelMessage {
                    channel_id: "priv-core".into(),
                    channel_epoch: 1,
                    sealed: sealed1,
                },
            ),
            fake_item(
                2,
                5,
                bob.pubkey_hash(),
                SocialEventKind::PrivateChannelMessage {
                    channel_id: "priv-core".into(),
                    channel_epoch: 0,
                    sealed: backdated_sealed,
                },
            ),
        ];

        // Carol (FromJoin) sees only epoch 1 message.
        let carol_ledger =
            PrivateChannelLedger::from_feed(repo_id, &epochs, &items, &[&carol_dev.kem]);
        let carol_ch = carol_ledger.channels.get("priv-core").unwrap();
        assert!(carol_ch.can_send(&carol.pubkey_hash()));
        assert_eq!(
            carol_ch
                .messages
                .iter()
                .map(|m| m.message.as_str())
                .collect::<Vec<_>>(),
            vec!["yeni-mesaj"]
        );

        // Bob (removed) cannot send, cannot read epoch 1, and his backdated message is dropped.
        let bob_ledger = PrivateChannelLedger::from_feed(repo_id, &epochs, &items, &[&bob_dev.kem]);
        let bob_ch = bob_ledger.channels.get("priv-core").unwrap();
        assert!(!bob_ch.can_send(&bob.pubkey_hash()));
        assert_eq!(
            bob_ch
                .messages
                .iter()
                .map(|m| m.message.as_str())
                .collect::<Vec<_>>(),
            vec!["eski-mesaj"]
        );
    }
}
