//! One bidirectional QUIC stream per RPC. A leading byte selects the frame
//! limit before allocation. Signed blob pages and signed profile packets may use
//! the larger class.
use crate::*;
use futures_util::StreamExt;
use iroh::{
    address_lookup::memory::MemoryLookup,
    endpoint::{presets, Connection, RecvStream, SendStream},
    protocol::{AcceptError, ProtocolHandler, Router},
    Endpoint, EndpointAddr, EndpointId, RelayMode, SecretKey,
};
use iroh_gossip::{Event, Gossip, GossipSender, TopicId};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};
use tokio::{
    sync::{broadcast, RwLock, Semaphore},
    task::JoinHandle,
    time::timeout,
};
use uuid::Uuid;

#[derive(Default)]
pub struct P2pNodeConfig {
    pub loopback_only: bool,
    pub secret_key: Option<SecretKey>,
}
impl P2pNodeConfig {
    pub fn loopback() -> Self {
        Self {
            loopback_only: true,
            secret_key: None,
        }
    }
    pub fn persistent(dir: &std::path::Path) -> P2pResult<Self> {
        let seed = ng_core::load_or_create_p2p_node_seed(dir)?;
        Ok(Self {
            loopback_only: false,
            secret_key: Some(SecretKey::from_bytes(&seed)),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum P2pEvent {
    /// Untrusted sync hint. Only verified RPC records may change local state.
    Announcement(GossipAnnouncement),
    Stored {
        repo_id: Uuid,
    },
    Quarantined {
        repo_id: Uuid,
    },
}

fn network(e: impl std::fmt::Display) -> P2pError {
    P2pError::Network(e.to_string())
}
fn invalid() -> P2pError {
    P2pError::Invalid("unexpected RPC frame or response".into())
}
fn limit(blob: bool) -> usize {
    if blob {
        MAX_BLOB_RPC_BYTES
    } else {
        MAX_CONTROL_RPC_BYTES
    }
}
trait Frame: Serialize + DeserializeOwned {
    fn blob(&self) -> bool;
}
impl Frame for P2pRequest {
    fn blob(&self) -> bool {
        matches!(
            self,
            Self::Push(Record::Blobs(_)) | Self::PushProfiles(_) | Self::PushHistory { .. }
        )
    }
}
impl Frame for P2pResponse {
    fn blob(&self) -> bool {
        matches!(
            self,
            Self::Record(Record::Blobs(_)) | Self::Profiles(Some(_))
        )
    }
}
async fn write(mut tx: SendStream, v: &impl Frame) -> P2pResult<()> {
    let bytes = postcard::to_stdvec(v)?;
    if bytes.len() > limit(v.blob()) {
        return Err(invalid());
    }
    tx.write_all(&[u8::from(v.blob())]).await.map_err(network)?;
    tx.write_all(&bytes).await.map_err(network)?;
    tx.finish().map_err(network)
}
async fn read<T: Frame>(mut rx: RecvStream) -> P2pResult<T> {
    let mut tag = [0];
    rx.read_exact(&mut tag).await.map_err(network)?;
    if tag[0] > 1 {
        return Err(invalid());
    }
    let blob = tag[0] == 1;
    let bytes = rx.read_to_end(limit(blob)).await.map_err(network)?;
    let (value, extra) = postcard::take_from_bytes::<T>(&bytes)?;
    if !extra.is_empty() || blob != value.blob() {
        return Err(invalid());
    }
    Ok(value)
}
struct Topic {
    sender: GossipSender,
    listener: JoinHandle<()>,
}
impl Drop for Topic {
    fn drop(&mut self) {
        self.listener.abort();
    }
}
#[derive(Clone)]
struct Service {
    store: P2pRepoStore,
    events: broadcast::Sender<P2pEvent>,
    topics: Arc<RwLock<HashMap<Uuid, Topic>>>,
    slots: Arc<Semaphore>,
    inbound_repos: Option<Arc<RwLock<HashSet<Uuid>>>>,
}
impl std::fmt::Debug for Service {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("P2pService")
    }
}
impl Service {
    async fn notify(&self, msg: GossipAnnouncement) -> P2pResult<()> {
        let sender = self
            .topics
            .read()
            .await
            .get(&msg.repo_id())
            .map(|t| t.sender.clone())
            .ok_or(P2pError::NotFound)?;
        // Keep distinct updates to the same repo from being deduplicated by gossip.
        let bytes = postcard::to_stdvec(&(Uuid::new_v4(), msg))?;
        timeout(RPC_TIMEOUT, sender.broadcast(bytes.into()))
            .await
            .map_err(network)?
            .map_err(network)
    }
    async fn observed(&self, repo_id: Uuid) {
        let _ = self.events.send(P2pEvent::Quarantined { repo_id });
        let _ = self
            .notify(GossipAnnouncement::EquivocationObserved { repo_id })
            .await;
    }
    async fn handle(&self, q: P2pRequest) -> P2pResult<P2pResponse> {
        use P2pResponse as R;
        let db = &self.store;
        let requested_repo = match &q {
            P2pRequest::GetRepoSummary { repo_id }
            | P2pRequest::FetchId { repo_id, .. }
            | P2pRequest::Has { repo_id, .. }
            | P2pRequest::FetchRecord { repo_id, .. }
            | P2pRequest::SupportsChatModeration { repo_id }
            | P2pRequest::SupportsChatChannels { repo_id }
            | P2pRequest::FetchProfiles { repo_id, .. } => *repo_id,
            P2pRequest::Push(record)
            | P2pRequest::PushHistory {
                continuation: record,
                ..
            } => record.repo_id(),
            P2pRequest::PushProfiles(packet) => packet.repo_id,
        };
        if let Some(repos) = &self.inbound_repos {
            if !repos.read().await.contains(&requested_repo) {
                return Err(P2pError::Denied);
            }
        }
        match &q {
            P2pRequest::GetRepoSummary { repo_id }
            | P2pRequest::FetchId { repo_id, .. }
            | P2pRequest::Has { repo_id, .. }
            | P2pRequest::FetchRecord { repo_id, .. }
            | P2pRequest::SupportsChatModeration { repo_id }
            | P2pRequest::SupportsChatChannels { repo_id }
            | P2pRequest::FetchProfiles { repo_id, .. } => db.check_read(*repo_id).await?,
            P2pRequest::Push(r)
            | P2pRequest::PushHistory {
                continuation: r, ..
            } => db.check_admission(r)?,
            P2pRequest::PushProfiles(packet) => db.check_read(packet.repo_id).await?,
        }
        Ok(match q {
            P2pRequest::SupportsChatModeration { .. } | P2pRequest::SupportsChatChannels { .. } => {
                R::Ok
            }
            P2pRequest::GetRepoSummary { repo_id } => R::Summary {
                count: db.count(repo_id).await?,
                latest_epoch: db.epochs(repo_id).await?.last().map(|e| e.epoch),
            },
            P2pRequest::FetchId { repo_id, index } => {
                let (hash, blob) = db.record_id(repo_id, index).await?;
                R::Id { hash, blob }
            }
            P2pRequest::Has { repo_id, hash } => R::Present(db.has(repo_id, hash).await?),
            P2pRequest::FetchRecord { repo_id, index } => {
                R::Record(db.record(repo_id, index).await?)
            }
            P2pRequest::FetchProfiles {
                repo_id,
                author,
                epoch,
                after,
                request,
            } => R::Profiles(
                db.profile_packet(repo_id, author, epoch, after, request)
                    .await?,
            ),
            P2pRequest::PushProfiles(packet) => {
                if db.store_profile_packet(&packet).await? {
                    let _ = self.events.send(P2pEvent::Stored {
                        repo_id: packet.repo_id,
                    });
                    let _ = self
                        .notify(GossipAnnouncement::Updated {
                            repo_id: packet.repo_id,
                        })
                        .await;
                }
                R::Ok
            }
            P2pRequest::Push(r) => {
                let repo_id = r.repo_id();
                let proof = matches!(r, Record::Proof(_));
                let result = db.push(r).await;
                if matches!(result, Err(P2pError::Equivocation)) || proof && result.is_ok() {
                    self.observed(repo_id).await
                }
                result?;
                let _ = self.events.send(P2pEvent::Stored { repo_id });
                R::Ok
            }
            P2pRequest::PushHistory {
                records,
                continuation,
            } => {
                let repo_id = continuation.repo_id();
                let result = db.backfill(records, continuation).await;
                if matches!(result, Err(P2pError::Equivocation)) {
                    self.observed(repo_id).await;
                }
                result?;
                let _ = self.events.send(P2pEvent::Stored { repo_id });
                R::Ok
            }
        })
    }
    async fn serve(&self, tx: SendStream, rx: RecvStream) -> P2pResult<()> {
        let _slot = self.slots.clone().try_acquire_owned().map_err(network)?;
        let reply = match self.handle(read(rx).await?).await {
            Ok(reply) => reply,
            Err(P2pError::StaleEpoch { latest_epoch }) => P2pResponse::StaleEpoch { latest_epoch },
            Err(err) => P2pResponse::Error(
                match err {
                    P2pError::Equivocation => "equivocation",
                    P2pError::Quarantined => "quarantined",
                    P2pError::NotFound => "not found",
                    P2pError::Quota => "quota",
                    P2pError::Denied => "denied",
                    _ => "rejected",
                }
                .into(),
            ),
        };
        write(tx, &reply).await
    }
}
impl ProtocolHandler for Service {
    async fn accept(&self, conn: Connection) -> Result<(), AcceptError> {
        while let Ok(Ok((tx, rx))) = timeout(RPC_TIMEOUT, conn.accept_bi()).await {
            if !matches!(timeout(RPC_TIMEOUT, self.serve(tx, rx)).await, Ok(Ok(()))) {
                break;
            }
        }
        Ok(())
    }
}
async fn rpc(conn: &Connection, q: P2pRequest) -> P2pResult<P2pResponse> {
    timeout(RPC_TIMEOUT, async {
        let (tx, rx) = conn.open_bi().await.map_err(network)?;
        write(tx, &q).await?;
        match read(rx).await? {
            P2pResponse::StaleEpoch { latest_epoch } => Err(P2pError::StaleEpoch { latest_epoch }),
            P2pResponse::Error(msg) => Err(match msg.as_str() {
                "equivocation" => P2pError::Equivocation,
                "quarantined" => P2pError::Quarantined,
                "not found" => P2pError::NotFound,
                "quota" => P2pError::Quota,
                "denied" => P2pError::Denied,
                _ => invalid(),
            }),
            response => Ok(response),
        }
    })
    .await
    .map_err(network)?
}

#[derive(Clone)]
pub struct P2pNode {
    router: Router,
    gossip: Gossip,
    lookup: MemoryLookup,
    service: Service,
    loopback: bool,
}
impl P2pNode {
    pub async fn start(config: P2pNodeConfig, store: P2pRepoStore) -> P2pResult<Self> {
        Self::start_bound(config, store, 0, false).await
    }

    /// Bind a persistent daemon to a configured UDP port. The loopback
    /// configuration always disables relays and non-local transports.
    pub async fn start_bound(
        config: P2pNodeConfig,
        store: P2pRepoStore,
        port: u16,
        no_relay: bool,
    ) -> P2pResult<Self> {
        Self::start_with_inbound(config, store, port, no_relay, None).await
    }

    /// Only serve registered repositories on the network. Local repository creation
    /// and outbound cloning keep the store's separate admission policy.
    pub async fn start_restricted(
        config: P2pNodeConfig,
        store: P2pRepoStore,
        repos: HashSet<Uuid>,
    ) -> P2pResult<Self> {
        Self::start_with_inbound(config, store, 0, false, Some(repos)).await
    }

    async fn start_with_inbound(
        config: P2pNodeConfig,
        store: P2pRepoStore,
        port: u16,
        no_relay: bool,
        inbound: Option<HashSet<Uuid>>,
    ) -> P2pResult<Self> {
        let lookup = MemoryLookup::new();
        let mut builder = if config.loopback_only {
            Endpoint::builder(presets::Minimal)
                .relay_mode(RelayMode::Disabled)
                .clear_ip_transports()
                .bind_addr(format!("127.0.0.1:{port}"))
                .map_err(network)?
        } else {
            let mut b = if no_relay {
                Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Disabled)
            } else {
                Endpoint::builder(presets::N0)
            };
            if port != 0 {
                b = b
                    .clear_ip_transports()
                    .bind_addr(format!("0.0.0.0:{port}"))
                    .map_err(network)?
                    .bind_addr_with_opts(
                        format!("[::]:{port}"),
                        iroh::endpoint::BindOpts::default().set_is_required(false),
                    )
                    .map_err(network)?;
            }
            b
        };
        if let Some(key) = config.secret_key {
            builder = builder.secret_key(key)
        }
        let endpoint = builder
            .address_lookup(lookup.clone())
            .bind()
            .await
            .map_err(network)?;
        let gossip = Gossip::builder()
            .max_message_size(MAX_GOSSIP_MSG_BYTES)
            .spawn(endpoint.clone());
        let service = Service {
            store,
            events: broadcast::channel(128).0,
            topics: Default::default(),
            slots: Arc::new(Semaphore::new(8)),
            inbound_repos: inbound.map(|repos| Arc::new(RwLock::new(repos))),
        };
        let router = Router::builder(endpoint)
            .accept(NETGROUND_P2P_ALPN, service.clone())
            .accept(iroh_gossip::ALPN, gossip.clone())
            .spawn();
        Ok(Self {
            router,
            gossip,
            lookup,
            service,
            loopback: config.loopback_only,
        })
    }
    /// Give relay discovery a bounded opportunity to populate the advertised address.
    pub async fn wait_for_relay(&self) {
        if !self.loopback {
            let _ = timeout(
                std::time::Duration::from_secs(8),
                self.router.endpoint().online(),
            )
            .await;
        }
    }
    pub fn node_id(&self) -> EndpointId {
        self.router.endpoint().id()
    }
    pub fn store(&self) -> &P2pRepoStore {
        &self.service.store
    }
    pub fn subscribe_events(&self) -> broadcast::Receiver<P2pEvent> {
        self.service.events.subscribe()
    }
    pub async fn ticket(&self, repo_id: Option<Uuid>) -> P2pResult<PeerTicketPayload> {
        let endpoint = self.router.endpoint();
        let addr = if self.loopback {
            let socket = endpoint
                .bound_sockets()
                .into_iter()
                .find(|a| a.ip().is_loopback())
                .ok_or(P2pError::NotFound)?;
            EndpointAddr::new(self.node_id()).with_ip_addr(socket)
        } else {
            endpoint.addr()
        };
        let epoch0_hash = if let Some(id) = repo_id {
            Some(epoch_bundle_hash(
                self.store()
                    .epochs(id)
                    .await?
                    .first()
                    .ok_or(P2pError::NotFound)?,
            ))
        } else {
            None
        };
        Ok(PeerTicketPayload {
            addr,
            repo_id,
            epoch0_hash,
        })
    }
    pub async fn register_inbound_repo(&self, id: Uuid) -> P2pResult<()> {
        if self.store().count(id).await? == 0 {
            return Err(P2pError::NotFound);
        }
        if let Some(repos) = &self.service.inbound_repos {
            repos.write().await.insert(id);
        }
        Ok(())
    }

    /// Subscribe and start joining known peers without waiting for an online peer.
    pub async fn watch_repo_topic(&self, id: Uuid, peers: &[EndpointAddr]) -> P2pResult<()> {
        let sender = self
            .service
            .topics
            .read()
            .await
            .get(&id)
            .map(|topic| topic.sender.clone());
        if let Some(sender) = sender {
            let ids = peers
                .iter()
                .map(|peer| {
                    self.lookup.add_endpoint_info(peer.clone());
                    peer.id
                })
                .collect();
            return sender.join_peers(ids).await.map_err(network);
        }
        self.subscribe_repo_topic(id, peers, false).await
    }

    pub async fn join_repo_topic(&self, id: Uuid, peers: &[EndpointAddr]) -> P2pResult<()> {
        self.subscribe_repo_topic(id, peers, true).await
    }

    async fn subscribe_repo_topic(
        &self,
        id: Uuid,
        peers: &[EndpointAddr],
        wait: bool,
    ) -> P2pResult<()> {
        let ids = peers
            .iter()
            .map(|peer| {
                self.lookup.add_endpoint_info(peer.clone());
                peer.id
            })
            .collect();
        let mut topic = self
            .gossip
            .subscribe(TopicId::from_bytes(repo_gossip_topic_id(id)), ids)
            .await
            .map_err(network)?;
        if wait && !peers.is_empty() {
            timeout(RPC_TIMEOUT, topic.joined())
                .await
                .map_err(network)?
                .map_err(network)?;
        }
        let (sender, mut receiver) = topic.split();
        let events = self.service.events.clone();
        let listener = tokio::spawn(async move {
            while let Some(Ok(event)) = receiver.next().await {
                if let Event::Received(msg) = event {
                    if msg.content.len() > MAX_GOSSIP_MSG_BYTES {
                        continue;
                    }
                    if let Ok(((_, hint), [])) =
                        postcard::take_from_bytes::<(Uuid, GossipAnnouncement)>(&msg.content)
                    {
                        if hint.repo_id() == id {
                            let _ = events.send(P2pEvent::Announcement(hint));
                        }
                    }
                }
            }
        });
        self.service
            .topics
            .write()
            .await
            .insert(id, Topic { sender, listener });
        Ok(())
    }
    pub async fn broadcast_announcement(&self, msg: GossipAnnouncement) -> P2pResult<()> {
        self.service.notify(msg).await
    }
    pub async fn shutdown(&self) -> P2pResult<()> {
        self.service.topics.write().await.clear();
        self.router.shutdown().await.map_err(network)
    }

    pub async fn supports_chat_moderation(&self, ticket: &PeerTicketPayload) -> P2pResult<bool> {
        let (conn, repo_id, _) = self.connect(ticket, false).await?;
        Ok(matches!(
            rpc(&conn, P2pRequest::SupportsChatModeration { repo_id }).await?,
            P2pResponse::Ok
        ))
    }

    pub async fn supports_chat_channels(&self, ticket: &PeerTicketPayload) -> P2pResult<bool> {
        let (conn, repo_id, _) = self.connect(ticket, false).await?;
        Ok(matches!(
            rpc(&conn, P2pRequest::SupportsChatChannels { repo_id }).await?,
            P2pResponse::Ok
        ))
    }

    async fn connect(
        &self,
        t: &PeerTicketPayload,
        allow_empty: bool,
    ) -> P2pResult<(Connection, Uuid, u64)> {
        let repo_id = t.repo_id.ok_or_else(invalid)?;
        let pin = t.epoch0_hash.ok_or_else(invalid)?;
        if let Some(root) = self.store().epochs(repo_id).await?.first() {
            if epoch_bundle_hash(root) != pin {
                return Err(P2pError::Denied);
            }
        }
        let conn = timeout(
            RPC_TIMEOUT,
            self.router
                .endpoint()
                .connect(t.addr.clone(), NETGROUND_P2P_ALPN),
        )
        .await
        .map_err(network)?
        .map_err(network)?;
        let P2pResponse::Summary { count, .. } =
            rpc(&conn, P2pRequest::GetRepoSummary { repo_id }).await?
        else {
            return Err(invalid());
        };
        if count == 0 {
            if !allow_empty {
                return Err(P2pError::NotFound);
            }
        } else {
            let P2pResponse::Record(Record::Epoch(root)) =
                rpc(&conn, P2pRequest::FetchRecord { repo_id, index: 0 }).await?
            else {
                return Err(invalid());
            };
            if root.repo_id != repo_id || root.epoch != 0 || epoch_bundle_hash(&root) != pin {
                return Err(P2pError::Denied);
            }
            verify_epoch(&root, None)?;
        }
        Ok((conn, repo_id, count))
    }
    /// Fetch only records missing locally. Gossip never supplies authoritative data.
    pub async fn sync_repo_with_peer(&self, t: &PeerTicketPayload) -> P2pResult<()> {
        let (conn, repo_id, count) = self.connect(t, false).await?;
        for index in 0..count {
            let P2pResponse::Id { hash, blob } =
                rpc(&conn, P2pRequest::FetchId { repo_id, index }).await?
            else {
                return Err(invalid());
            };
            if self.store().has(repo_id, hash).await? {
                continue;
            }
            let P2pResponse::Record(record) =
                rpc(&conn, P2pRequest::FetchRecord { repo_id, index }).await?
            else {
                return Err(invalid());
            };
            if record.repo_id() != repo_id
                || blob != matches!(record, Record::Blobs(_))
                || *blake3::hash(&postcard::to_stdvec(&record)?).as_bytes() != hash
            {
                return Err(invalid());
            }
            if index == 0
                && !matches!(&record,Record::Epoch(e) if e.epoch==0 && Some(epoch_bundle_hash(e))==t.epoch0_hash)
            {
                return Err(P2pError::Denied);
            }
            let proof = matches!(record, Record::Proof(_));
            match self.store().ingest_history(record).await {
                Err(P2pError::Equivocation) => self.service.observed(repo_id).await,
                Err(P2pError::Quarantined) => continue,
                Err(e) => return Err(e),
                Ok(()) if proof => self.service.observed(repo_id).await,
                Ok(()) => {
                    let _ = self.service.events.send(P2pEvent::Stored { repo_id });
                }
            }
        }
        if let Some(epoch) = self.store().epochs(repo_id).await?.last() {
            for (author, request) in profile_slots(epoch) {
                let after = self
                    .store()
                    .profile_packet(repo_id, author, epoch.epoch, 0, request)
                    .await
                    .ok()
                    .flatten()
                    .map_or(0, |packet| packet.revision);
                match rpc(
                    &conn,
                    P2pRequest::FetchProfiles {
                        repo_id,
                        author,
                        epoch: epoch.epoch,
                        after,
                        request,
                    },
                )
                .await
                {
                    Ok(P2pResponse::Profiles(Some(packet)))
                        if packet.repo_id == repo_id
                            && packet.author == author
                            && packet.is_request() == request =>
                    {
                        let _ = self.store().store_profile_packet(&packet).await;
                    }
                    Ok(P2pResponse::Profiles(_)) => {}
                    // A peer on the previous protocol version closes the stream.
                    _ => break,
                }
            }
        }
        Ok(())
    }
    pub async fn push_record(&self, t: &PeerTicketPayload, r: Record) -> P2pResult<()> {
        if t.repo_id != Some(r.repo_id()) {
            return Err(invalid());
        }
        if let Record::Epoch(e) = &r {
            if e.epoch == 0 && Some(epoch_bundle_hash(e)) != t.epoch0_hash {
                return Err(P2pError::Denied);
            }
        }
        let (conn, _, _) = self.connect(t, true).await?;
        push(&conn, r).await
    }
    /// Each stored signed page is transmitted in one bounded stream.
    pub async fn push_to_peer(&self, t: &PeerTicketPayload) -> P2pResult<()> {
        self.push_journal(t, None).await
    }

    pub(crate) async fn push_with_continuation(
        &self,
        t: &PeerTicketPayload,
        continuation: Record,
    ) -> P2pResult<()> {
        self.push_journal(t, Some(continuation)).await
    }

    async fn push_journal(
        &self,
        t: &PeerTicketPayload,
        continuation: Option<Record>,
    ) -> P2pResult<()> {
        let (conn, repo_id, _) = self.connect(t, true).await?;
        let mut stale = HashMap::<_, (u64, Vec<Record>)>::new();
        let mut pending_epoch = None;
        for index in 0..self.store().count(repo_id).await? {
            let (hash, _) = self.store().record_id(repo_id, index).await?;
            match rpc(&conn, P2pRequest::Has { repo_id, hash }).await? {
                P2pResponse::Present(true) => continue,
                P2pResponse::Present(false) => {}
                _ => return Err(invalid()),
            }
            let record = self.store().record(repo_id, index).await?;
            let stream = control_stream(&record);
            if let Some(key) = stream {
                if let Some((epoch, records)) = stale.get_mut(&key) {
                    if record.epoch() < *epoch {
                        records.push(record);
                        continue;
                    }
                    if record.epoch() == *epoch {
                        let (_, records) = stale.remove(&key).expect("pending control stream");
                        push_history(&conn, records, record).await?;
                        continue;
                    }
                }
            }
            match push(&conn, record.clone()).await {
                Ok(()) => {}
                Err(P2pError::StaleEpoch { latest_epoch }) => {
                    if let Some(key) = stream {
                        stale.insert(key, (latest_epoch, vec![record]));
                    } else if matches!(record, Record::Blobs(_)) {
                        let anchor = continuation.as_ref().filter(|anchor| {
                            matches!(anchor, Record::Manifest(_))
                                && anchor.epoch() == latest_epoch
                                && anchor.stream() == record.stream()
                        });
                        let anchor = match anchor {
                            Some(anchor) => Some(anchor.clone()),
                            None => {
                                self.store()
                                    .blob_continuation(&record, latest_epoch)
                                    .await?
                            }
                        };
                        if let Some(anchor) = anchor {
                            push_history(&conn, vec![record], anchor).await?;
                        } else {
                            pending_epoch = Some(latest_epoch);
                        }
                    } else {
                        pending_epoch = Some(latest_epoch);
                    }
                }
                Err(e) => return Err(e),
            }
        }
        if let Some(continuation) = continuation {
            if let Some((epoch, records)) =
                control_stream(&continuation).and_then(|key| stale.remove(&key))
            {
                if epoch == continuation.epoch() {
                    return push_history(&conn, records, continuation).await;
                }
            }
            return push(&conn, continuation).await;
        }
        pending_epoch = stale
            .values()
            .map(|(epoch, _)| *epoch)
            .chain(pending_epoch)
            .max();
        if let Some(epoch) = self.store().epochs(repo_id).await?.last() {
            for (author, request) in profile_slots(epoch) {
                if let Ok(Some(packet)) = self
                    .store()
                    .profile_packet(repo_id, author, epoch.epoch, 0, request)
                    .await
                {
                    if !matches!(
                        rpc(&conn, P2pRequest::PushProfiles(packet)).await,
                        Ok(P2pResponse::Ok)
                    ) {
                        break;
                    }
                }
            }
        }
        match pending_epoch {
            Some(latest_epoch) => Err(P2pError::StaleEpoch { latest_epoch }),
            None => Ok(()),
        }
    }
}

fn control_stream(record: &Record) -> Option<(StreamId, bool)> {
    match record {
        Record::Manifest(_) => record.stream().map(|stream| (stream, false)),
        Record::Social(_) => record.stream().map(|stream| (stream, true)),
        _ => None,
    }
}

async fn push_history(
    conn: &Connection,
    records: Vec<Record>,
    continuation: Record,
) -> P2pResult<()> {
    match rpc(
        conn,
        P2pRequest::PushHistory {
            records,
            continuation,
        },
    )
    .await?
    {
        P2pResponse::Ok => Ok(()),
        _ => Err(invalid()),
    }
}

fn profile_slots(epoch: &ng_crypto::EpochBundle) -> impl Iterator<Item = (Hash, bool)> + '_ {
    epoch.members.iter().flat_map(|member| {
        [true, false]
            .into_iter()
            .filter(|request| *request || member.role == ng_crypto::Role::Admin)
            .map(|request| (member.user_pubkey_hash, request))
    })
}

async fn push(conn: &Connection, r: Record) -> P2pResult<()> {
    if !matches!(rpc(conn, P2pRequest::Push(r)).await?, P2pResponse::Ok) {
        return Err(invalid());
    }
    Ok(())
}
