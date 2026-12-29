//! P2P operations backed by an endpoint shared across the desktop session.
use super::*;
use ng_core::{init_identity_local, DecryptedFeedItem, RepoSyncMode};
use ng_p2p::{
    epoch_bundle_hash, GossipAnnouncement, P2pClient, P2pError, P2pEvent, P2pNode, P2pNodeConfig,
    P2pRepoStore, PeerRegistry, PeerTicketPayload, PinningPolicy, Record, StreamId,
};
use tokio::sync::{broadcast, Mutex};

#[derive(Debug, Serialize)]
pub struct DesktopPeerView {
    pub node_id: String,
    pub ticket: String,
}

#[derive(Debug, Serialize)]
pub struct DesktopP2pStatus {
    pub node_id: String,
    pub repo_id: Uuid,
    pub epoch0_hash: String,
    pub epoch: u64,
    pub records: u64,
    pub peers: Vec<DesktopPeerView>,
}

#[derive(Debug, Serialize)]
pub struct DesktopEquivocation {
    pub kind: &'static str,
    pub epoch: u64,
    pub author_pubkey_hash: Option<String>,
    pub device_id: Option<Uuid>,
    pub quarantined: bool,
}

#[derive(Default)]
struct Runtime {
    client: Option<Arc<P2pClient>>,
    forwarder: Option<tokio::task::JoinHandle<()>>,
    closed: bool,
}

pub(super) struct DesktopP2p {
    runtime: Mutex<Runtime>,
    pub(super) operations: Mutex<()>,
    signals: broadcast::Sender<P2pEvent>,
    pub(super) loopback_only: bool,
}

impl Default for DesktopP2p {
    fn default() -> Self {
        Self {
            runtime: Mutex::default(),
            operations: Mutex::default(),
            signals: broadcast::channel(128).0,
            loopback_only: false,
        }
    }
}

fn invalid(reason: impl Into<String>) -> DesktopBackendError {
    DesktopBackendError::InvalidArgument(reason.into())
}

fn pin_ticket(
    mut ticket: PeerTicketPayload,
    state: &LocalRepoState,
) -> Result<PeerTicketPayload, DesktopBackendError> {
    let pin = epoch_bundle_hash(
        state
            .epochs
            .first()
            .ok_or_else(|| invalid("missing genesis epoch"))?,
    );
    match (ticket.repo_id, ticket.epoch0_hash) {
        (None, None) => {
            ticket.repo_id = Some(state.repo_id);
            ticket.epoch0_hash = Some(pin);
        }
        (Some(id), Some(hash)) if id == state.repo_id && hash == pin => {}
        _ => return Err(invalid("ticket does not match the pinned repository")),
    }
    Ok(ticket)
}

impl DesktopBackend {
    /// Disable external relays and bind only loopback for isolated desktop instances.
    pub fn with_p2p_loopback(mut self) -> Self {
        self.p2p.loopback_only = true;
        self
    }

    pub(super) async fn p2p_client(&self) -> Result<Arc<P2pClient>, DesktopBackendError> {
        let mut runtime = self.p2p.runtime.lock().await;
        if runtime.closed {
            return Err(invalid("P2P runtime is closed"));
        }
        if let Some(client) = &runtime.client {
            return Ok(client.clone());
        }
        let dir = self.data_dir.clone();
        let loopback = self.p2p.loopback_only;
        let mut config =
            tokio::task::spawn_blocking(move || P2pNodeConfig::persistent(&dir)).await??;
        config.loopback_only = loopback;
        let store = P2pRepoStore::open(&self.data_dir, PinningPolicy::for_v2_restore()).await?;
        let tracked = LocalStore::new(&self.data_dir)
            .list_repos()?
            .into_iter()
            .filter(|entry| entry.sync_mode == RepoSyncMode::P2p)
            .filter_map(|entry| {
                load_repo_state(&entry.local_path)
                    .ok()
                    .filter(|state| {
                        state.sync_mode == RepoSyncMode::P2p && state.repo_id == entry.repo_id
                    })
                    .map(|_| entry.repo_id)
            })
            .collect::<HashSet<_>>();
        let node = P2pNode::start_restricted(config, store, tracked.clone()).await?;
        for id in tracked {
            self.watch_p2p_repo(&node, id).await;
        }
        let client = P2pClient::new(
            node,
            &self.data_dir,
            self.vault.clone(),
            self.approval_gate.clone(),
        )?;
        let mut events = client.node.subscribe_events();
        let signals = self.p2p.signals.clone();
        runtime.forwarder = Some(tokio::spawn(async move {
            loop {
                match events.recv().await {
                    Ok(event) => {
                        let _ = signals.send(event);
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        }));
        let client = Arc::new(client);
        runtime.client = Some(client.clone());
        Ok(client)
    }

    async fn watch_p2p_repo(&self, node: &P2pNode, id: Uuid) {
        if let Ok(peers) = self.peers(id) {
            let addresses = peers
                .into_iter()
                .map(|ticket| ticket.addr)
                .collect::<Vec<_>>();
            let _ = node.watch_repo_topic(id, &addresses).await;
        }
    }

    pub fn p2p_events(&self) -> broadcast::Receiver<P2pEvent> {
        self.p2p.signals.subscribe()
    }

    pub async fn subscribe_p2p_events(
        &self,
    ) -> Result<broadcast::Receiver<P2pEvent>, DesktopBackendError> {
        self.p2p_client().await?;
        Ok(self.p2p_events())
    }

    pub async fn shutdown_p2p(&self) -> Result<(), DesktopBackendError> {
        let mut runtime = self.p2p.runtime.lock().await;
        runtime.closed = true;
        if let Some(forwarder) = runtime.forwarder.take() {
            forwarder.abort();
        }
        if let Some(client) = runtime.client.take() {
            client.node.shutdown().await?;
        }
        Ok(())
    }

    pub async fn init_identity_p2p(&self) -> Result<IdentityOverview, DesktopBackendError> {
        let _guard = self.p2p.operations.lock().await;
        let vault = self.vault.clone();
        let data_dir = self.data_dir.clone();
        tokio::task::spawn_blocking(move || {
            if vault.load_device_identity()?.is_some() || vault.load_root_public()?.is_some() {
                return Err(invalid("this profile already has an identity"));
            }
            init_identity_local(&vault, &data_dir)?;
            Ok::<_, DesktopBackendError>(())
        })
        .await??;
        self.identity_overview()?
            .ok_or_else(|| invalid("identity is unavailable"))
    }

    pub async fn init_repo_p2p(
        &self,
        path: &Path,
        name: &str,
        policy: RepoPolicy,
    ) -> Result<WorkspaceItem, DesktopBackendError> {
        let _guard = self.p2p.operations.lock().await;
        if name.trim().is_empty() {
            return Err(invalid("repository name must not be empty"));
        }
        let client = self.p2p_client().await?;
        let id = client.init_repo(path, name.trim(), policy, None).await?;
        client.node.register_inbound_repo(id).await?;
        self.watch_p2p_repo(&client.node, id).await;
        self.build_workspace_item(path, true).await
    }

    pub async fn clone_repo_p2p(
        &self,
        ticket: &str,
        path: &Path,
    ) -> Result<WorkspaceItem, DesktopBackendError> {
        let _guard = self.p2p.operations.lock().await;
        let ticket = PeerTicketPayload::decode(ticket)?;
        let client = self.p2p_client().await?;
        let id = client.clone_repo(path, &ticket).await?;
        client.node.register_inbound_repo(id).await?;
        self.watch_p2p_repo(&client.node, id).await;
        self.build_workspace_item(path, true).await
    }

    fn peer_registry(&self) -> PeerRegistry {
        PeerRegistry(self.data_dir.clone())
    }

    fn p2p_state(&self, id: Uuid) -> Result<LocalRepoState, DesktopBackendError> {
        let state = load_repo_state(&self.resolve_repo_path(id)?)?;
        if state.repo_id != id || state.sync_mode != RepoSyncMode::P2p {
            return Err(invalid("expected a tracked P2P repository"));
        }
        Ok(state)
    }

    fn peers(&self, id: Uuid) -> Result<Vec<PeerTicketPayload>, DesktopBackendError> {
        Ok(self
            .peer_registry()
            .load()?
            .into_iter()
            .filter(|ticket| ticket.repo_id == Some(id))
            .collect())
    }

    pub async fn get_p2p_status(&self, id: Uuid) -> Result<DesktopP2pStatus, DesktopBackendError> {
        let state = self.p2p_state(id)?;
        let client = self.p2p_client().await?;
        let store = client.node.store();
        let epochs = store.epochs(id).await?;
        let first = state
            .epochs
            .first()
            .ok_or_else(|| invalid("missing genesis epoch"))?;
        let peers = self
            .peers(id)?
            .into_iter()
            .map(|ticket| {
                Ok(DesktopPeerView {
                    node_id: ticket.addr.id.to_string(),
                    ticket: ticket.encode()?,
                })
            })
            .collect::<Result<_, P2pError>>()?;
        Ok(DesktopP2pStatus {
            node_id: client.node.node_id().to_string(),
            repo_id: id,
            epoch0_hash: hex_encode(&epoch_bundle_hash(first)),
            epoch: epochs.last().map_or(0, |epoch| epoch.epoch),
            records: store.count(id).await?,
            peers,
        })
    }

    pub async fn get_repo_p2p_ticket(
        &self,
        id: Uuid,
        peer_node_id: Option<&str>,
    ) -> Result<String, DesktopBackendError> {
        let state = self.p2p_state(id)?;
        let client = self.p2p_client().await?;
        let ticket = if let Some(node_id) = peer_node_id {
            self.peers(id)?
                .into_iter()
                .find(|ticket| ticket.addr.id.to_string() == node_id)
                .ok_or_else(|| invalid("unknown peer"))?
        } else {
            client
                .prepare_project_ticket(&self.resolve_repo_path(id)?)
                .await?;
            client.node.wait_for_relay().await;
            client.node.ticket(Some(id)).await?
        };
        Ok(pin_ticket(ticket, &state)?.encode()?)
    }

    pub async fn add_p2p_peer(
        &self,
        id: Uuid,
        ticket: &str,
    ) -> Result<DesktopP2pStatus, DesktopBackendError> {
        let _guard = self.p2p.operations.lock().await;
        let ticket = pin_ticket(PeerTicketPayload::decode(ticket)?, &self.p2p_state(id)?)?;
        let client = self.p2p_client().await?;
        if ticket.addr.id == client.node.node_id() {
            return Err(invalid("cannot add this node as its own peer"));
        }
        let registry = self.peer_registry();
        let mut peers = registry.load()?;
        peers.retain(|existing| existing.repo_id != Some(id) || existing.addr.id != ticket.addr.id);
        peers.push(ticket);
        registry.save(&peers)?;
        self.watch_p2p_repo(&client.node, id).await;
        self.get_p2p_status(id).await
    }

    pub async fn remove_p2p_peer(
        &self,
        id: Uuid,
        node_id: &str,
    ) -> Result<DesktopP2pStatus, DesktopBackendError> {
        let _guard = self.p2p.operations.lock().await;
        self.p2p_state(id)?;
        let registry = self.peer_registry();
        let mut peers = registry.load()?;
        peers.retain(|ticket| ticket.repo_id != Some(id) || ticket.addr.id.to_string() != node_id);
        registry.save(&peers)?;
        self.get_p2p_status(id).await
    }

    async fn exchange_with_peers(
        &self,
        client: &P2pClient,
        state: &LocalRepoState,
        push: bool,
    ) -> Result<Vec<String>, DesktopBackendError> {
        let peers = self.peers(state.repo_id)?;
        if let Ok(path) = self.resolve_repo_path(state.repo_id) {
            let _ = client.sync_member_profiles(&path, state).await;
        }
        let mut failures = Vec::new();
        let mut received = false;
        let mut reachable = Vec::new();
        for ticket in peers {
            let ticket = pin_ticket(ticket, state)?;
            match client.node.sync_repo_with_peer(&ticket).await {
                Ok(()) => {
                    received = true;
                    reachable.push(ticket);
                }
                Err(P2pError::NotFound) if push => reachable.push(ticket),
                Err(error) => failures.push(format!("{}: {error}", ticket.addr.id)),
            }
        }
        let mut sent = false;
        if push {
            for ticket in reachable {
                match client.node.push_to_peer(&ticket).await {
                    Ok(()) => sent = true,
                    Err(error) => failures.push(format!("{}: {error}", ticket.addr.id)),
                }
            }
        }
        if !received && !sent && !failures.is_empty() {
            return Err(invalid(failures.join("\n")));
        }
        Ok(failures)
    }

    pub async fn sync_p2p_repo(&self, id: Uuid) -> Result<FetchView, DesktopBackendError> {
        let _guard = self.p2p.operations.lock().await;
        let state = self.p2p_state(id)?;
        if self.peers(id)?.is_empty() {
            return Err(invalid("add a peer before synchronizing"));
        }
        let client = self.p2p_client().await?;
        let previous_social_count = client.node.store().social_count(id).await?;
        let warnings = self.exchange_with_peers(&client, &state, true).await?;
        let path = self.resolve_repo_path(id)?;
        self.p2p_fetch_view(&client, &path, previous_social_count, warnings)
            .await
    }

    pub async fn list_p2p_equivocations(
        &self,
        id: Uuid,
    ) -> Result<Vec<DesktopEquivocation>, DesktopBackendError> {
        self.p2p_state(id)?;
        let client = self.p2p_client().await?;
        let store = client.node.store();
        let mut findings = Vec::new();
        for index in 0..store.count(id).await? {
            let (_, blob) = store.record_id(id, index).await?;
            if blob {
                continue;
            }
            let Record::Proof(proof) = store.record(id, index).await? else {
                continue;
            };
            let stream = proof.stream();
            let (kind, marker) = match &proof {
                ng_p2p::EquivocationProof::EpochConflict(..) => (
                    "epoch",
                    StreamId {
                        author_pubkey_hash: [0; 32],
                        device_id: Uuid::nil(),
                    },
                ),
                ng_p2p::EquivocationProof::ManifestConflict(..) => {
                    ("manifest", stream.expect("manifest proof has device"))
                }
                ng_p2p::EquivocationProof::SocialConflict(..) => {
                    ("social", stream.expect("social proof has device"))
                }
            };
            findings.push(DesktopEquivocation {
                kind,
                epoch: proof.epoch(),
                author_pubkey_hash: stream.map(|id| hex_encode(&id.author_pubkey_hash)),
                device_id: stream.map(|id| id.device_id),
                quarantined: store.quarantined(id, marker).await?,
            });
        }
        Ok(findings)
    }

    pub async fn get_crypto_proof_for_repo(
        &self,
        id: Uuid,
        commit_oid: Option<&str>,
    ) -> Result<CryptoProofView, DesktopBackendError> {
        let path = self.resolve_repo_path(id)?;
        if !is_p2p(&path)? {
            return self.get_crypto_proof(id, commit_oid);
        }
        let state = load_repo_state(&path)?;
        let epoch = state.current_epoch()?.epoch;
        let status = inspect_repo_status(&path)?;
        if commit_oid.is_none() && is_status_dirty(&status) {
            let (added, removed) = count_diff_lines(&compute_repo_diff(&path, None, None)?);
            return Ok(unsigned_proof_view(
                epoch,
                0,
                status.head_oid,
                None,
                added,
                removed,
            ));
        }
        let Some(oid) = commit_oid.or(status.head_oid.as_deref()) else {
            return Ok(unsigned_proof_view(epoch, 0, None, None, 0, 0));
        };
        let summary = resolve_commit_summary(&path, oid)?;
        let (added, removed) = compute_commit_line_delta(&path, &summary)?;
        let client = self.p2p_client().await?;
        for (manifest, payload) in client.verified_heads(&path).await?.into_iter().rev() {
            if commit_reachable_from_refs(&path, &summary.oid, &payload.refs)? {
                return Ok(CryptoProofView {
                    verified: true,
                    status_label: STATUS_VERIFIED.into(),
                    signature_scheme: SIGNATURE_SCHEME_LABEL.into(),
                    key_commitment_verified: true,
                    epoch: manifest.epoch,
                    manifest_seq: manifest.seq,
                    state_root_fingerprint: Some(manifest.state_root_fingerprint()),
                    author_pubkey_hash: Some(hex_encode(&manifest.author_pubkey_hash)),
                    commit_oid: Some(summary.oid),
                    timestamp_unix: Some(summary.timestamp_unix),
                    changed_lines_added: added,
                    changed_lines_removed: removed,
                });
            }
        }
        Ok(unsigned_proof_view(
            epoch,
            0,
            Some(summary.oid),
            Some(summary.timestamp_unix),
            added,
            removed,
        ))
    }

    pub(super) async fn feed_for_path(
        &self,
        path: &Path,
    ) -> Result<Vec<DecryptedFeedItem>, DesktopBackendError> {
        if is_p2p(path)? {
            return Ok(self.p2p_client().await?.read_verified_feed(path).await?);
        }
        Ok(self.build_offline_client().read_feed(path).await?)
    }

    async fn p2p_fetch_view(
        &self,
        client: &P2pClient,
        path: &Path,
        previous_social_count: usize,
        warnings: Vec<String>,
    ) -> Result<FetchView, DesktopBackendError> {
        let remote_refs = client.materialize_local(path).await?.into_keys().collect();
        let state = load_repo_state(path)?;
        Ok(FetchView {
            repo_id: state.repo_id,
            epoch: state.current_epoch()?.epoch,
            manifest_seq: state.latest_manifest.as_ref().map(|manifest| manifest.seq),
            new_social_events: client
                .node
                .store()
                .social_count(state.repo_id)
                .await?
                .saturating_sub(previous_social_count),
            state_root_fingerprint: state
                .latest_manifest
                .as_ref()
                .map(ng_vcs::SignedManifest::state_root_fingerprint),
            warnings,
            remote_refs,
        })
    }

    pub(super) async fn fetch_p2p(&self, path: &Path) -> Result<FetchView, DesktopBackendError> {
        let _guard = self.p2p.operations.lock().await;
        let state = load_repo_state(path)?;
        let client = self.p2p_client().await?;
        let previous_social_count = client.node.store().social_count(state.repo_id).await?;
        let warnings = self.exchange_with_peers(&client, &state, false).await?;
        self.p2p_fetch_view(&client, path, previous_social_count, warnings)
            .await
    }

    pub(super) async fn pull_p2p(
        &self,
        path: &Path,
        remote_ref: Option<&str>,
    ) -> Result<PullView, DesktopBackendError> {
        let fetch = self.fetch_p2p(path).await?;
        let client = self.p2p_client().await?;
        let remote_ref = match remote_ref {
            Some(name) => name.to_owned(),
            None => {
                let status = inspect_repo_status(path)?;
                let branch = status.head_branch.as_deref().unwrap_or("main");
                let own = client.stream().remote_prefix();
                let mut candidates = fetch.remote_refs.iter().filter(|name| {
                    !name.starts_with(&own)
                        && name.splitn(5, '/').nth(4)
                            == Some(branch.trim_start_matches("refs/heads/"))
                });
                let first = candidates
                    .next()
                    .ok_or_else(|| invalid("no matching P2P branch"))?;
                if candidates.next().is_some() {
                    return Err(invalid("select a P2P branch explicitly"));
                }
                first.clone()
            }
        };
        let outcome = client.checkout_remote_ref(path, &remote_ref).await?;
        Ok(PullView {
            fetch,
            checked_out_ref: Some(remote_ref),
            checked_out_commit: Some(outcome.new_head),
        })
    }

    async fn require_p2p_chat_moderation(
        &self,
        client: &ng_p2p::P2pClient,
        repo_id: Uuid,
    ) -> Result<(), DesktopBackendError> {
        for peer in self.peers(repo_id)? {
            if !matches!(client.node.supports_chat_moderation(&peer).await, Ok(true)) {
                return Err(DesktopBackendError::InvalidArgument(
                    "Sohbet moderasyonu için bağlı eşlerin güncel ve çevrimiçi olması gerekiyor."
                        .into(),
                ));
            }
        }
        Ok(())
    }

    pub(super) async fn send_p2p_event(
        &self,
        path: &Path,
        kind: SocialEventKind,
    ) -> Result<u64, DesktopBackendError> {
        let client = self.p2p_client().await?;
        let state = load_repo_state(path)?;
        if matches!(kind, SocialEventKind::ChatVisibility { .. }) {
            self.require_p2p_chat_moderation(&client, state.repo_id)
                .await?;
        }
        if matches!(kind, SocialEventKind::ChatChannels { .. }) {
            for peer in self.peers(state.repo_id)? {
                if !matches!(client.node.supports_chat_channels(&peer).await, Ok(true)) {
                    return Err(DesktopBackendError::InvalidArgument(
                        "Kanal yönetimi için bağlı eşlerin güncel ve çevrimiçi olması gerekiyor."
                            .into(),
                    ));
                }
            }
        }
        let seq = client.send_social_event(path, kind, None).await?;
        let _ = client
            .node
            .broadcast_announcement(GossipAnnouncement::Updated {
                repo_id: state.repo_id,
            })
            .await;
        Ok(seq)
    }

    pub(super) async fn commit_and_push_p2p(
        &self,
        path: &Path,
        ping: Option<String>,
        prepare: impl FnOnce() -> Result<(String, u32), ng_vcs::VcsError> + Send + 'static,
    ) -> Result<CommitAndPushResult, DesktopBackendError> {
        let _guard = self.p2p.operations.lock().await;
        let client = self.p2p_client().await?;
        let state = load_repo_state(path)?;
        // Learn about membership changes before authorizing local Git changes.
        let warnings = self
            .exchange_with_peers(&client, &state, false)
            .await
            .unwrap_or_else(|error| vec![error.to_string()]);
        let ((commit_oid, changed_files_count), manifest_seq) = client
            .prepare_and_push_local(path, ping.clone(), move || Ok(prepare()?))
            .await?;
        let ping_seq = if let Some(message) = ping.filter(|message| !message.trim().is_empty()) {
            let event = if commit_oid.is_empty() {
                SocialEventKind::ChatNote {
                    message,
                    mentions: vec![],
                }
            } else {
                SocialEventKind::CommitPing {
                    message,
                    commit_oid: commit_oid.clone(),
                    changed_files_count,
                    mentions: vec![],
                }
            };
            Some(client.send_social_event(path, event, None).await?)
        } else {
            None
        };
        let state = load_repo_state(path)?;
        let mut warnings = warnings;
        warnings.extend(
            self.exchange_with_peers(&client, &state, true)
                .await
                .unwrap_or_else(|error| vec![error.to_string()]),
        );
        let fingerprint = state
            .latest_manifest
            .as_ref()
            .ok_or_else(|| invalid("missing local manifest"))?
            .state_root_fingerprint();
        Ok(CommitAndPushResult {
            commit_oid,
            changed_files_count,
            receipt: PushReceiptView {
                repo_id: state.repo_id,
                epoch: state.current_epoch()?.epoch,
                manifest_seq,
                state_root_fingerprint: fingerprint,
                uploaded_chunks: None,
                ping_seq,
            },
            warnings,
        })
    }

    pub(super) async fn preflight_p2p_local_save(
        &self,
        path: &Path,
    ) -> Result<(), DesktopBackendError> {
        let _guard = self.p2p.operations.lock().await;
        let client = self.p2p_client().await?;
        client.preflight_local_write(path).await?;
        Ok(())
    }

    pub(super) async fn invite_p2p(
        &self,
        path: &Path,
        bundle: &MemberInviteBundle,
        role: Role,
    ) -> Result<u64, DesktopBackendError> {
        Ok(self
            .p2p_client()
            .await?
            .invite_member(path, bundle, role)
            .await?)
    }

    pub(super) async fn transfer_p2p_admin(
        &self,
        path: &Path,
        target: [u8; 32],
        expected: u64,
    ) -> Result<u64, DesktopBackendError> {
        let _guard = self.p2p.operations.lock().await;
        let state = load_repo_state(path)?;
        let client = self.p2p_client().await?;
        self.exchange_with_peers(&client, &state, false).await?;
        Ok(client.transfer_admin(path, target, expected).await?)
    }

    pub(super) async fn set_p2p_member_role(
        &self,
        path: &Path,
        target: [u8; 32],
        role: Role,
    ) -> Result<u64, DesktopBackendError> {
        let _guard = self.p2p.operations.lock().await;
        let state = load_repo_state(path)?;
        let client = self.p2p_client().await?;
        self.exchange_with_peers(&client, &state, false).await?;
        if role == Role::Moderator {
            self.require_p2p_chat_moderation(&client, state.repo_id)
                .await?;
        }
        Ok(client.set_member_role(path, target, role).await?)
    }

    pub(super) async fn revoke_p2p(
        &self,
        path: &Path,
        hash: [u8; 32],
    ) -> Result<u64, DesktopBackendError> {
        Ok(self.p2p_client().await?.revoke_member(path, hash).await?)
    }

    pub(super) async fn export_p2p_backup(
        &self,
        path: &Path,
        out: &Path,
    ) -> Result<BackupExportView, DesktopBackendError> {
        let client = self.p2p_client().await?;
        client.export_cold_backup_v2(path, out).await?;
        let out_file = out.to_owned();
        tokio::task::spawn_blocking(move || {
            let archive = ng_core::backup::ColdBackupArchiveV2::read(&out_file)?;
            let mut social_event_count = 0;
            let mut manifest_seq = None;
            for entry in archive.journal {
                if let ng_core::backup::ArchivedRecord::Control(bytes) = entry {
                    match postcard::from_bytes::<Record>(&bytes).map_err(P2pError::from)? {
                        Record::Social(_) => social_event_count += 1,
                        Record::Manifest(item) => {
                            manifest_seq = Some(manifest_seq.unwrap_or(0u64).max(item.manifest.seq))
                        }
                        _ => {}
                    }
                }
            }
            Ok(BackupExportView {
                repo_id: archive.repo_id,
                epoch: archive.epochs.last().map_or(0, |e| e.epoch),
                manifest_seq,
                social_event_count,
                chunk_count: archive.chunks.len(),
                archive_bytes: std::fs::metadata(&out_file)?.len(),
                out_file,
            })
        })
        .await?
    }

    pub(super) async fn restore_p2p_backup(
        &self,
        backup: &Path,
        path: &Path,
        kit: &[u8],
        passphrase: &str,
    ) -> Result<RestoredRepoView, DesktopBackendError> {
        let _guard = self.p2p.operations.lock().await;
        let repo_id = ng_p2p::restore_cold_backup_v2_with_kit(
            backup,
            path,
            &self.data_dir,
            kit,
            passphrase,
            self.approval_gate.as_ref(),
        )
        .await?;
        let state = load_repo_state(path)?;
        let status = inspect_repo_status(path)?;
        let restored_feed_count = match self.p2p_client().await {
            Ok(client) => {
                client.node.register_inbound_repo(repo_id).await?;
                self.watch_p2p_repo(&client.node, repo_id).await;
                client
                    .read_verified_feed(path)
                    .await
                    .map_or(0, |items| items.len())
            }
            Err(_) => 0,
        };
        Ok(RestoredRepoView {
            repo_id,
            repo_name: state.repo_name.clone(),
            epoch: state.current_epoch()?.epoch,
            manifest_seq: state.latest_manifest.as_ref().map(|m| m.seq),
            checked_out_ref: status.head_branch,
            checked_out_commit: status.head_oid,
            restored_feed_count,
        })
    }

    pub(super) async fn update_p2p_policy(
        &self,
        path: &Path,
        patch: RepoPolicyPatch,
    ) -> Result<(u64, RepoPolicy), DesktopBackendError> {
        Ok(self
            .p2p_client()
            .await?
            .update_repo_policy_patch(path, patch)
            .await?)
    }
}

pub(super) fn is_p2p(path: &Path) -> Result<bool, DesktopBackendError> {
    Ok(load_repo_state(path)?.sync_mode == RepoSyncMode::P2p)
}
