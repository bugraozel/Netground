//! Serverless repository operations. Only this layer holds epoch secrets.
use crate::*;
use ng_core::{
    backup::{unwrap_all_epoch_keys_for_kem, EpochKeyMaps},
    enforce_strict_mode, load_repo_state, repo_state_path, save_repo_state, ApprovalAction,
    HumanApprovalGate, LocalRepoState, LocalStore, MemberInviteBundle, RepoRegistryEntry,
    RepoSyncMode, SecretVault,
};
use ng_crypto::{
    create_initial_epoch, rotate_epoch, CodeHistoryPolicy, DeviceIdentity, EpochBundle, RepoPolicy,
    Role, SocialHistoryPolicy, UserRootIdentity,
};
use ng_social::{
    create_signed_event, verify_and_decrypt_event, SocialEventKind, SocialEventPayload,
};
use ng_vcs::*;
use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
    sync::Arc,
};
use uuid::Uuid;

type Refs = BTreeMap<String, String>;

impl StreamId {
    pub fn remote_prefix(&self) -> String {
        format!(
            "refs/remotes/p2p/{}-{}/",
            &blake3::Hash::from(self.author_pubkey_hash).to_hex()[..16],
            &self.device_id.simple().to_string()[..16]
        )
    }
}

pub struct P2pClient {
    pub node: P2pNode,
    pub identity: MemberInviteBundle,
    local: LocalStore,
    device: DeviceIdentity,
    vault: Arc<dyn SecretVault>,
    gate: Arc<dyn HumanApprovalGate>,
    writes: tokio::sync::Mutex<()>,
}

fn invalid(reason: &str) -> P2pError {
    P2pError::Invalid(reason.into())
}
fn base(epochs: &[EpochBundle]) -> u64 {
    epochs
        .iter()
        .rev()
        .find(|e| e.policy.code_history == CodeHistoryPolicy::FreshBaseline)
        .map_or(0, |e| e.epoch)
}
fn check_ticket(t: &PeerTicketPayload, s: &LocalRepoState) -> P2pResult<()> {
    if t.repo_id != Some(s.repo_id) || t.epoch0_hash != s.epochs.first().map(epoch_bundle_hash) {
        return Err(P2pError::Denied);
    }
    Ok(())
}
impl P2pClient {
    pub fn new(
        node: P2pNode,
        dir: &Path,
        vault: Arc<dyn SecretVault>,
        gate: Arc<dyn HumanApprovalGate>,
    ) -> P2pResult<Self> {
        let device = vault.load_device_identity()?.ok_or(P2pError::Denied)?;
        let identity = MemberInviteBundle {
            user_public: vault.load_root_public()?.ok_or(P2pError::Denied)?,
            device_public: device.public_bundle(),
        };
        Ok(Self {
            node,
            identity,
            device,
            vault,
            gate,
            local: LocalStore::new(dir),
            writes: Default::default(),
        })
    }
    pub fn stream(&self) -> StreamId {
        StreamId {
            author_pubkey_hash: self.identity.pubkey_hash(),
            device_id: self.device.device_id,
        }
    }
    fn register(&self, p: &Path, s: &LocalRepoState) -> P2pResult<()> {
        save_repo_state(p, s)?;
        self.local.register_repo(RepoRegistryEntry {
            repo_id: s.repo_id,
            repo_name: s.repo_name.clone(),
            local_path: p.to_owned(),
            sync_mode: RepoSyncMode::P2p,
        })?;
        Ok(())
    }
    pub async fn init_repo(
        &self,
        p: &Path,
        name: &str,
        policy: RepoPolicy,
        root: Option<&UserRootIdentity>,
    ) -> P2pResult<Uuid> {
        if repo_state_path(p).exists() {
            return Err(invalid("already tracked"));
        }
        let owned;
        let admin = match root {
            Some(r) => r,
            None => {
                owned = self.vault.load_root_identity()?.ok_or(P2pError::Denied)?;
                &owned
            }
        };
        if admin.pubkey_hash() != self.identity.pubkey_hash() {
            return Err(P2pError::Denied);
        }
        let id = Uuid::new_v4();
        let (epoch, _, _) = create_initial_epoch(id, admin, &self.device, policy)?;
        import_p2p_bundle(p, &[], &Refs::new())?;
        self.node.store().push(Record::Epoch(epoch.clone())).await?;
        let mut s = LocalRepoState::new(id, name.into(), vec![epoch]);
        s.sync_mode = RepoSyncMode::P2p;
        self.register(p, &s)?;
        Ok(id)
    }
    fn keys(&self, s: &LocalRepoState) -> P2pResult<EpochKeyMaps> {
        Ok(unwrap_all_epoch_keys_for_kem(&s.epochs, &self.device.kem)?)
    }

    pub async fn sync_member_profiles(&self, path: &Path, state: &LocalRepoState) -> P2pResult<()> {
        let epoch = state.current_epoch()?;
        let (_, keys) = self.keys(state)?;
        let Some(key) = keys.get(&epoch.epoch) else {
            return Ok(());
        };
        let registry =
            ng_core::member_profiles::ProfileRegistry::new(self.local.base_dir(), &state.epochs)?;
        registry.merge_restored_snapshot(path)?;
        let store = self.node.store();
        for member in &epoch.members {
            if member.role == Role::Admin {
                if let Some(packet) = store
                    .profile_packet(
                        state.repo_id,
                        member.user_pubkey_hash,
                        epoch.epoch,
                        registry.revision()?,
                        false,
                    )
                    .await?
                {
                    let _ = registry.receive_packet(&packet, key);
                }
            }
        }
        let author = self.identity.pubkey_hash();
        if registry.can_confirm(&self.device) {
            for member in &epoch.members {
                if let Some(packet) = store
                    .profile_packet(state.repo_id, member.user_pubkey_hash, epoch.epoch, 0, true)
                    .await?
                {
                    let _ = registry.receive_request(&packet, key, &self.device);
                }
            }
        } else if let Some(packet) = registry.pending_request_packet(author, &self.device, key)? {
            store.store_profile_packet(&packet).await?;
        }
        if let Some(packet) = registry.publish_packet(author, &self.device, key)? {
            if store.store_profile_packet(&packet).await? {
                let _ = self
                    .node
                    .broadcast_announcement(GossipAnnouncement::Updated {
                        repo_id: state.repo_id,
                    })
                    .await;
            }
        }
        Ok(())
    }
    async fn refresh(
        &self,
        p: &Path,
        peer: Option<&PeerTicketPayload>,
    ) -> P2pResult<LocalRepoState> {
        let mut s = load_repo_state(p)?;
        if s.sync_mode != RepoSyncMode::P2p {
            return Err(invalid("expected P2P repository"));
        }
        if let Some(t) = peer {
            check_ticket(t, &s)?;
            self.node.sync_repo_with_peer(t).await?;
        }
        let epochs = self.node.store().epochs(s.repo_id).await?;
        if !epochs.starts_with(&s.epochs) {
            return Err(invalid("local epoch fork or rollback"));
        }
        if epochs.len() != s.epochs.len() {
            s.epochs = epochs;
            save_repo_state(p, &s)?;
        }
        Ok(s)
    }
    pub async fn clone_repo(&self, p: &Path, t: &PeerTicketPayload) -> P2pResult<Uuid> {
        let id = t.repo_id.ok_or(P2pError::Denied)?;
        if t.epoch0_hash.is_none() || p.exists() && p.read_dir()?.next().is_some() {
            return Err(invalid("missing pin or nonempty target"));
        }
        self.node.sync_repo_with_peer(t).await?;
        let mut s = LocalRepoState::new(id, id.to_string(), self.node.store().epochs(id).await?);
        s.sync_mode = RepoSyncMode::P2p;
        check_ticket(t, &s)?;
        let refs = self.materialize(p, &mut s).await?;
        checkout_admin(p, &s, &refs)?;
        self.register(p, &s)?;
        let registry = PeerRegistry(self.local.base_dir().to_owned());
        let mut peers = registry.load()?;
        if !peers.contains(t) {
            peers.push(t.clone());
            registry.save(&peers)?;
        }
        Ok(id)
    }
    async fn heads(
        store: &P2pRepoStore,
        s: &LocalRepoState,
    ) -> P2pResult<BTreeMap<StreamId, P2pManifestEnvelope>> {
        let mut heads = BTreeMap::new();
        for r in store.metadata_records(s.repo_id).await? {
            if let Record::Manifest(m) = r {
                if m.manifest.epoch >= base(&s.epochs) {
                    heads.insert(m.stream(), m);
                }
            }
        }
        for stream in heads.keys().copied().collect::<Vec<_>>() {
            if store.quarantined(s.repo_id, stream).await? {
                heads.remove(&stream);
            }
        }
        Ok(heads)
    }
    async fn materialize(&self, p: &Path, s: &mut LocalRepoState) -> P2pResult<Refs> {
        let refs = Self::import_records(self.node.store(), p, s, &self.keys(s)?.0).await?;
        let _ = self.sync_member_profiles(p, s).await;
        Ok(refs)
    }
    async fn import_records(
        store: &P2pRepoStore,
        p: &Path,
        s: &mut LocalRepoState,
        keys: &HashMap<u64, ng_crypto::VcsEpochKey>,
    ) -> P2pResult<Refs> {
        let mut result = Refs::new();
        let floor = base(&s.epochs);
        import_p2p_bundle(p, &[], &Refs::new())?;
        for (stream, m) in Self::heads(store, s).await? {
            let epoch = s
                .epochs
                .get(m.manifest.epoch as usize)
                .ok_or_else(|| invalid("epoch changed during sync"))?;
            let payload =
                verify_and_decrypt_manifest(&m.manifest, keys, writer_key(epoch, stream)?)?;
            let mut refs = Refs::new();
            for (name, oid) in payload.refs {
                let branch = name
                    .strip_prefix("refs/heads/")
                    .ok_or_else(|| invalid("unexpected peer ref"))?;
                refs.insert(format!("{}{branch}", stream.remote_prefix()), oid);
            }
            for pack in payload.pack_manifest {
                if pack.epoch < floor || pack.epoch > epoch.epoch {
                    return Err(invalid("pack outside history window"));
                }
                let mut chunks = HashMap::new();
                let mut remaining = MAX_PACK_EXPANDED_BYTES + MAX_CHUNK_ENVELOPE_BYTES;
                for id in &pack.chunk_ids {
                    if !chunks.contains_key(id) {
                        let c = store.chunk(s.repo_id, *id).await?;
                        if c.epoch != pack.epoch {
                            return Err(invalid("chunk epoch mismatch"));
                        }
                        remaining = remaining
                            .checked_sub(c.envelope.ciphertext.len())
                            .ok_or_else(|| invalid("oversize pack"))?;
                        chunks.insert(*id, c);
                    }
                }
                let raw = decrypt_and_join_pack(s.repo_id, keys, &pack.chunk_ids, &chunks)?;
                if blake3::hash(&raw).as_bytes() != &pack.pack_id {
                    return Err(invalid("pack hash mismatch"));
                }
                import_p2p_bundle(p, &raw, &Refs::new())?;
            }
            import_p2p_bundle(p, &[], &refs)?;
            result.extend(refs);
            if s.current_epoch()?.member_role(&stream.author_pubkey_hash) == Some(Role::Admin) {
                s.repo_name = payload.repo_name;
            }
        }
        Ok(result)
    }
    pub async fn fetch(&self, p: &Path, t: &PeerTicketPayload) -> P2pResult<Refs> {
        let mut s = self.refresh(p, Some(t)).await?;
        self.materialize(p, &mut s).await
    }
    /// Decrypt current, non-quarantined stream heads for local verification UI.
    pub async fn verified_heads(
        &self,
        path: &Path,
    ) -> P2pResult<Vec<(SignedManifest, ManifestPayload)>> {
        let state = self.refresh(path, None).await?;
        let (keys, _) = self.keys(&state)?;
        let mut result = Vec::new();
        for (stream, item) in Self::heads(self.node.store(), &state).await? {
            let epoch = state
                .epochs
                .get(item.manifest.epoch as usize)
                .ok_or(P2pError::NotFound)?;
            let payload =
                verify_and_decrypt_manifest(&item.manifest, &keys, writer_key(epoch, stream)?)?;
            result.push((item.manifest, payload));
        }
        result.sort_by_key(|(manifest, _)| (manifest.epoch, manifest.seq));
        Ok(result)
    }

    /// Materialize remote tracking refs solely from the local P2P store.
    pub async fn materialize_local(&self, p: &Path) -> P2pResult<Refs> {
        let mut s = self.refresh(p, None).await?;
        self.materialize(p, &mut s).await
    }
    /// Materialize locally and safely check out `remote` without performing network RPCs.
    pub async fn checkout_remote_ref(
        &self,
        p: &Path,
        remote: &str,
    ) -> P2pResult<SafeCheckoutOutcome> {
        let refs = self.materialize_local(p).await?;
        if !refs.contains_key(remote) {
            return Err(P2pError::NotFound);
        }
        Ok(checkout_ref_safely(
            p,
            remote,
            SafeCheckoutOptions {
                allow_unborn_head: true,
                ..Default::default()
            },
        )?)
    }
    pub async fn pull(
        &self,
        p: &Path,
        t: &PeerTicketPayload,
        remote: &str,
    ) -> P2pResult<SafeCheckoutOutcome> {
        let refs = self.fetch(p, t).await?;
        if !refs.contains_key(remote) {
            return Err(P2pError::NotFound);
        }
        Ok(checkout_ref_safely(
            p,
            remote,
            SafeCheckoutOptions {
                allow_unborn_head: true,
                ..Default::default()
            },
        )?)
    }

    async fn authorize(&self, s: &LocalRepoState, action: ApprovalAction) -> P2pResult<()> {
        writer_key(s.current_epoch()?, self.stream())?;
        if self
            .node
            .store()
            .quarantined(s.repo_id, self.stream())
            .await?
        {
            return Err(P2pError::Quarantined);
        }
        enforce_strict_mode(&s.current_policy()?, self.gate.as_ref(), action).await?;
        Ok(())
    }
    async fn publish(&self, item: Record, t: Option<&PeerTicketPayload>) -> P2pResult<()> {
        if let Some(peer) = t {
            self.node.push_record(peer, item.clone()).await?;
        }
        self.node.store().push(item).await
    }
    pub async fn push(&self, p: &Path, t: Option<&PeerTicketPayload>) -> P2pResult<u64> {
        let _guard = self.writes.lock().await;
        for _ in 0..3 {
            let s = self.refresh(p, t).await?;
            self.authorize(
                &s,
                ApprovalAction::Push {
                    repo_name: s.repo_name.clone(),
                    message: None,
                },
            )
            .await?;
            if let Some(peer) = t {
                self.node.push_to_peer(peer).await?;
            }
            match self.upload(p, &s, t, false).await {
                Err(P2pError::StaleEpoch { .. }) if t.is_some() => continue,
                result => return result,
            }
        }
        Err(invalid("epoch changed repeatedly"))
    }
    /// Complete approval and membership checks before changing the worktree.
    pub async fn prepare_and_push_local<T>(
        &self,
        path: &Path,
        message: Option<String>,
        prepare: impl FnOnce() -> P2pResult<T> + Send + 'static,
    ) -> P2pResult<(T, u64)>
    where
        T: Send + 'static,
    {
        let _guard = self.writes.lock().await;
        let state = self
            .authorize_local_write(path, |repo_name| ApprovalAction::Push {
                repo_name,
                message,
            })
            .await?;
        let prepared = tokio::task::spawn_blocking(prepare)
            .await
            .map_err(|error| invalid(&format!("worktree operation failed: {error}")))??;
        let seq = self.upload(path, &state, None, false).await?;
        Ok((prepared, seq))
    }

    /// Check current local membership and policy without uploading the worktree.
    pub async fn preflight_local_write(&self, path: &Path) -> P2pResult<()> {
        let _guard = self.writes.lock().await;
        self.authorize_local_write(path, |repo_name| ApprovalAction::SaveLocal { repo_name })
            .await?;
        Ok(())
    }

    async fn authorize_local_write(
        &self,
        path: &Path,
        action: impl FnOnce(String) -> ApprovalAction + Send,
    ) -> P2pResult<LocalRepoState> {
        let state = self.refresh(path, None).await?;
        self.authorize(&state, action(state.repo_name.clone()))
            .await?;
        Ok(state)
    }

    async fn upload(
        &self,
        p: &Path,
        s: &LocalRepoState,
        t: Option<&PeerTicketPayload>,
        baseline: bool,
    ) -> P2pResult<u64> {
        let (keys, _) = self.keys(s)?;
        let key = &keys[&s.current_epoch()?.epoch];
        let stream = self.stream();
        let mut prev = None;
        let mut seq = 1;
        for r in self.node.store().metadata_records(s.repo_id).await? {
            if let Record::Manifest(m) = r {
                if m.stream() == stream {
                    prev = Some(m.manifest.state_hash());
                    seq = m.manifest.seq + 1;
                }
            }
        }
        let branch = read_head_branch_ref(p)?.unwrap_or_else(|| "refs/heads/main".into());
        // Reuse a cumulative pack list only if this worktree cached the
        // exact stream tip. Otherwise rebuild the reachable graph.
        let mut pack_manifest = Vec::new();
        let mut known = std::collections::HashSet::new();
        if let Some(last) = s
            .latest_manifest
            .as_ref()
            .filter(|m| !baseline && m.epoch >= base(&s.epochs) && Some(m.state_hash()) == prev)
        {
            let e = s
                .epochs
                .get(last.epoch as usize)
                .ok_or(P2pError::NotFound)?;
            pack_manifest =
                verify_and_decrypt_manifest(last, &keys, writer_key(e, stream)?)?.pack_manifest;
            known.clone_from(&s.known_oids);
        }
        let (raw, mut refs, exported) = if baseline {
            export_fresh_baseline_bundle(p, &branch, "Fresh baseline snapshot")?
        } else if base(&s.epochs) > 0 {
            let mut anchor = None;
            let floor = base(&s.epochs);
            for item in self.node.store().metadata_records(s.repo_id).await? {
                if let Record::Manifest(m) = item {
                    if m.manifest.epoch != floor
                        || m.stream().author_pubkey_hash
                            != s.epochs[floor as usize].author_pubkey_hash
                    {
                        continue;
                    }
                    let payload = verify_and_decrypt_manifest(
                        &m.manifest,
                        &keys,
                        writer_key(&s.epochs[floor as usize], m.stream())?,
                    )?;
                    anchor = payload.refs.into_values().next();
                    if anchor.is_some() {
                        break;
                    }
                }
            }
            if let Some(oid) = anchor {
                if !only_baseline_root(p, &oid)? {
                    return Err(invalid("checkout the new baseline before pushing"));
                }
                export_git_objects_bundle_for_refs(p, &known, &[branch])?
            } else {
                export_fresh_baseline_bundle(p, &branch, "Fresh baseline snapshot")?
            }
        } else {
            export_git_objects_bundle(p, &known)?
        };
        refs.retain(|name, _| name.starts_with("refs/heads/"));
        known.extend(exported);
        if !raw.is_empty() {
            let (chunk_ids, chunks) = split_and_encrypt_pack(s.repo_id, key, &raw)?;
            for page in chunks.chunks(MAX_BLOBS_PER_PAGE) {
                let signed =
                    SignedBlobBatch::sign(s.repo_id, stream, page.to_vec(), &self.device.signing)?;
                self.publish(Record::Blobs(signed), t).await?;
            }
            pack_manifest.push(PackRecord {
                pack_id: *blake3::hash(&raw).as_bytes(),
                epoch: key.epoch,
                chunk_ids,
            });
        }
        let payload = ManifestPayload {
            repo_name: s.repo_name.clone(),
            refs,
            pack_manifest,
        };
        let manifest = create_signed_manifest(
            s.repo_id,
            key,
            seq,
            prev,
            &payload,
            &self.device.signing,
            stream.author_pubkey_hash,
        )?;
        self.publish(
            Record::Manifest(P2pManifestEnvelope {
                device_id: stream.device_id,
                manifest: manifest.clone(),
            }),
            t,
        )
        .await?;
        let mut state = s.clone();
        state.latest_manifest = Some(manifest);
        state.known_oids = known;
        save_repo_state(p, &state)?;
        Ok(seq)
    }
    pub async fn send_social_event(
        &self,
        p: &Path,
        kind: SocialEventKind,
        t: Option<&PeerTicketPayload>,
    ) -> P2pResult<u64> {
        let _guard = self.writes.lock().await;
        let stream = self.stream();
        for _ in 0..3 {
            let s = self.refresh(p, t).await?;
            self.authorize(
                &s,
                ApprovalAction::SendPing {
                    repo_name: s.repo_name.clone(),
                    preview: format!("{kind:?}"),
                },
            )
            .await?;
            if let Some(peer) = t {
                self.node.push_to_peer(peer).await?;
            }
            let (_, keys) = self.keys(&s)?;
            let mut seq = 1;
            let mut prev = None;
            for r in self.node.store().metadata_records(s.repo_id).await? {
                if let Record::Social(m) = r {
                    if m.stream() == stream {
                        prev = Some(m.event.event_hash());
                        seq = m.event.seq + 1;
                    }
                }
            }
            let payload = SocialEventPayload {
                author_display_hint: stream.remote_prefix(),
                created_at_unix: chrono::Utc::now().timestamp(),
                kind: kind.clone(),
            };
            let event = create_signed_event(
                s.repo_id,
                &keys[&s.current_epoch()?.epoch],
                seq,
                prev,
                &payload,
                &self.device.signing,
                stream.author_pubkey_hash,
            )?;
            match self
                .publish(
                    Record::Social(P2pSocialEnvelope {
                        device_id: stream.device_id,
                        event,
                    }),
                    t,
                )
                .await
            {
                Err(P2pError::StaleEpoch { .. }) if t.is_some() => continue,
                result => {
                    result?;
                    return Ok(seq);
                }
            }
        }
        Err(invalid("epoch changed repeatedly"))
    }
    pub async fn read_feed(&self, p: &Path) -> P2pResult<Vec<SocialEventPayload>> {
        Ok(self
            .read_verified_feed(p)
            .await?
            .into_iter()
            .map(|item| item.payload)
            .collect())
    }

    /// Return the signed metadata alongside each decrypted, non-quarantined event.
    pub async fn read_verified_feed(&self, p: &Path) -> P2pResult<Vec<ng_core::DecryptedFeedItem>> {
        let s = self.refresh(p, None).await?;
        let (_, keys) = self.keys(&s)?;
        let mut sorted = BTreeMap::new();
        for r in self.node.store().metadata_records(s.repo_id).await? {
            if let Record::Social(m) = r {
                let stream = m.stream();
                if self.node.store().quarantined(s.repo_id, stream).await? {
                    continue;
                }
                let e = &m.event;
                if let Some(item) = verify_and_decrypt_event(
                    e,
                    &keys,
                    writer_key(
                        s.epochs
                            .get(e.epoch as usize)
                            .ok_or_else(|| invalid("epoch changed during sync"))?,
                        stream,
                    )?,
                    e.prev_event_hash,
                )? {
                    sorted.insert(
                        (item.created_at_unix, stream, e.seq),
                        ng_core::DecryptedFeedItem {
                            seq: e.seq,
                            epoch: e.epoch,
                            event_hash: e.event_hash(),
                            author_pubkey_hash: e.author_pubkey_hash,
                            payload: item,
                        },
                    );
                }
            }
        }
        Ok(sorted.into_values().collect())
    }
    pub async fn invite_member(
        &self,
        p: &Path,
        invite: &MemberInviteBundle,
        role: Role,
    ) -> P2pResult<u64> {
        self.invite_member_with_options(p, invite, role, false)
            .await
    }
    pub async fn invite_member_with_options(
        &self,
        p: &Path,
        invite: &MemberInviteBundle,
        role: Role,
        grant_social_history: bool,
    ) -> P2pResult<u64> {
        self.rotate(p, Change::Invite(invite, role, grant_social_history))
            .await
            .map(|(epoch, _)| epoch)
    }
    pub async fn revoke_member(&self, p: &Path, hash: Hash) -> P2pResult<u64> {
        self.rotate(p, Change::Revoke(hash))
            .await
            .map(|(epoch, _)| epoch)
    }
    pub async fn set_member_role(&self, p: &Path, hash: Hash, role: Role) -> P2pResult<u64> {
        self.rotate(p, Change::Role(hash, role))
            .await
            .map(|(epoch, _)| epoch)
    }
    pub async fn update_repo_policy(&self, p: &Path, policy: RepoPolicy) -> P2pResult<u64> {
        self.rotate(p, Change::Policy(policy))
            .await
            .map(|(epoch, _)| epoch)
    }

    pub async fn update_repo_policy_patch(
        &self,
        path: &Path,
        patch: ng_core::RepoPolicyPatch,
    ) -> P2pResult<(u64, RepoPolicy)> {
        self.rotate(path, Change::PolicyPatch(patch)).await
    }

    async fn rotate(&self, p: &Path, change: Change<'_>) -> P2pResult<(u64, RepoPolicy)> {
        let _guard = self.writes.lock().await;
        let mut s = self.refresh(p, None).await?;
        let old = s.current_epoch()?;
        let hash = self.identity.pubkey_hash();
        if old.member_role(&hash) != Some(Role::Admin) {
            return Err(P2pError::Denied);
        }
        let mut members = old.members.clone();
        let mut policy = old.policy;
        let mut grant_invitee = None;
        let summary = match change {
            Change::Invite(bundle, role, grant_social_history) => {
                if old.member_role(&bundle.pubkey_hash()).is_some() {
                    return Err(invalid("member already exists"));
                }
                if grant_social_history {
                    if policy.social_history != SocialHistoryPolicy::Full {
                        return Err(invalid("grant_social_history requires social history full"));
                    }
                    grant_invitee = Some(bundle.pubkey_hash());
                }
                members.push(bundle.to_member_entry(role));
                format!("invite {:?} as {role:?}", bundle.pubkey_hash())
            }
            Change::Revoke(target) => {
                if target == hash || old.member_role(&target).is_none() {
                    return Err(P2pError::Denied);
                }
                members.retain(|m| m.user_pubkey_hash != target);
                format!("revoke {target:?}")
            }
            Change::Role(target, role) => {
                if old.member_role(&target) == Some(role) {
                    return Ok((old.epoch, old.policy));
                }
                members = ng_core::members_with_role(old, target, role)?;
                format!("change member {target:?} to {role:?}")
            }
            Change::Policy(new) => {
                policy = new;
                format!("update policy to {new:?}")
            }
            Change::PolicyPatch(patch) => {
                policy = patch.apply(old.policy);
                if old.policy == policy {
                    return Ok((old.epoch, old.policy));
                }
                format!("update policy to {policy:?}")
            }
        };
        self.authorize(
            &s,
            ApprovalAction::AdminEpochChange {
                repo_name: s.repo_name.clone(),
                summary,
            },
        )
        .await?;
        let mut grant: Vec<_> = old
            .members
            .iter()
            .filter(|m| {
                members
                    .iter()
                    .any(|next| next.user_pubkey_hash == m.user_pubkey_hash)
            })
            .map(|m| m.user_pubkey_hash)
            .collect();
        if let Some(invitee) = grant_invitee {
            grant.push(invitee);
        }
        let (vcs, soc) = self.keys(&s)?;
        let fresh = policy.code_history == CodeHistoryPolicy::FreshBaseline;
        if fresh {
            let branch = read_head_branch_ref(p)?.unwrap_or_else(|| "refs/heads/main".into());
            for (author, m) in Self::heads(self.node.store(), &s).await? {
                let payload = verify_and_decrypt_manifest(
                    &m.manifest,
                    &vcs,
                    writer_key(
                        s.epochs
                            .get(m.manifest.epoch as usize)
                            .ok_or_else(|| invalid("epoch changed during sync"))?,
                        author,
                    )?,
                )?;
                for oid in payload.refs.values() {
                    if !commit_is_ancestor(p, oid, &branch)? {
                        return Err(invalid("baseline would omit peer commits"));
                    }
                }
            }
            export_fresh_baseline_bundle(p, &branch, "Fresh baseline snapshot")?;
        }
        let floor = base(&s.epochs);
        let mut vh: Vec<_> = vcs
            .into_values()
            .filter(|k| !fresh && k.epoch >= floor)
            .collect();
        let mut sh: Vec<_> = soc
            .into_values()
            .filter(|k| policy.social_history == SocialHistoryPolicy::Full || k.epoch == old.epoch)
            .collect();
        vh.sort_by_key(|k| k.epoch);
        sh.sort_by_key(|k| k.epoch);
        let (next, _, _) = rotate_epoch(
            old,
            &vh,
            &sh,
            members,
            policy,
            &self.device.signing,
            hash,
            &grant,
        )?;
        self.node.store().push(Record::Epoch(next.clone())).await?;
        s.epochs.push(next);
        save_repo_state(p, &s)?;
        if fresh {
            self.upload(p, &s, None, true).await?;
        }
        Ok((s.current_epoch()?.epoch, policy))
    }
}
enum Change<'a> {
    Invite(&'a MemberInviteBundle, Role, bool),
    Revoke(Hash),
    Role(Hash, Role),
    Policy(RepoPolicy),
    PolicyPatch(ng_core::RepoPolicyPatch),
}

/// A merge must not reintroduce an independent pre-reset parent.
fn only_baseline_root(p: &Path, anchor: &str) -> P2pResult<bool> {
    let err = |e: String| P2pError::Vcs(VcsError::Git(e));
    let repo = gix::open(p).map_err(|e| err(e.to_string()))?;
    let mut todo = vec![repo.head_id().map_err(|e| err(e.to_string()))?.detach()];
    let mut seen = std::collections::HashSet::new();
    while let Some(oid) = todo.pop() {
        if !seen.insert(oid) {
            continue;
        }
        let commit = repo.find_commit(oid).map_err(|e| err(e.to_string()))?;
        let mut parents = commit.parent_ids().peekable();
        if parents.peek().is_none() && oid != anchor {
            return Ok(false);
        }
        todo.extend(parents.map(|p| p.detach()));
    }
    Ok(true)
}

fn checkout_admin(p: &Path, s: &LocalRepoState, refs: &Refs) -> P2pResult<()> {
    let admins: Vec<_> = s
        .current_epoch()?
        .members
        .iter()
        .filter(|m| m.role == Role::Admin)
        .flat_map(|m| {
            m.devices.iter().map(|d| {
                StreamId {
                    author_pubkey_hash: m.user_pubkey_hash,
                    device_id: d.device_id,
                }
                .remote_prefix()
            })
        })
        .collect();
    if let Some(name) = refs
        .keys()
        .filter(|r| admins.iter().any(|prefix| r.starts_with(prefix)))
        .min_by_key(|r| match r.splitn(5, '/').nth(4) {
            Some("main") => 0,
            Some("master") => 1,
            _ => 2,
        })
    {
        checkout_ref_safely(
            p,
            name,
            SafeCheckoutOptions {
                allow_unborn_head: true,
                ..Default::default()
            },
        )?;
    }
    Ok(())
}
mod archive;
pub use archive::restore_cold_backup_v2_with_kit;
