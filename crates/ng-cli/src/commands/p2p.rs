//! Route commands before resolving any HTTP server or constructing its transport.
use super::*;
use crate::sanitize_terminal_text as safe;
use ng_core::{
    init_identity_local, load_repo_state, repo_state_path, LocalRepoState, RepoSyncMode,
};
use ng_p2p::{
    epoch_bundle_hash, P2pClient, P2pError, P2pNode, P2pNodeConfig, P2pRepoStore, PeerRegistry,
    PeerTicketPayload, PinningPolicy, Record,
};
use std::io::Read;

#[derive(Debug, Subcommand)]
pub enum P2pCommand {
    /// Show the local node identity, pinned repository and replication state.
    Status,
    /// Generate a repository invitation for this node or a configured seed.
    Ticket {
        /// Serve this repository until Ctrl+C so another device can connect.
        #[arg(long, conflicts_with = "peer")]
        listen: bool,
        /// Issue the invitation for a configured peer by node ID.
        #[arg(long)]
        peer: Option<String>,
    },
    /// Manage the peers associated with this repository.
    Peer {
        #[command(subcommand)]
        command: PeerCommand,
    },
    /// Exchange signed records with all configured peers.
    Sync,
    /// Show verified conflicts and their current quarantine status.
    Equivocations,
}

#[derive(Debug, Subcommand)]
pub enum PeerCommand {
    /// Add or refresh a node or repository ticket.
    Add { ticket: String },
    /// List peer node IDs.
    List,
    /// Remove a peer by node ID from this repository only.
    Remove { node_id: String },
}

fn invalid(reason: &str) -> CliError {
    CliError::InvalidArgument(reason.into())
}

fn repo_path(cmd: &Command) -> Option<&Path> {
    Some(match cmd {
        Command::P2p { path, .. } => path,
        Command::Repo {
            command: RepoCommand::Policy(a),
        } => &a.path,
        Command::Invite(a) => &a.path,
        Command::Member {
            command: MemberCommand::Revoke(a),
        } => &a.path,
        Command::Push(a) => &a.path,
        Command::Ping(a) => &a.path,
        Command::Pull(a) => &a.path,
        Command::Fetch(a) | Command::Feed(a) => &a.path,
        Command::Backup {
            command: BackupCommand::Export(a),
        } => &a.path,
        Command::Backup {
            command: BackupCommand::Snapshot(a),
        } => &a.path,
        _ => return None,
    })
}

pub(super) fn handles(cmd: &Command) -> Result<bool, CliError> {
    Ok(match cmd {
        Command::P2p { .. } => true,
        Command::Identity {
            command: IdentityCommand::Init(a),
        } => a.p2p,
        Command::Repo {
            command: RepoCommand::Init(a),
        } => {
            if repo_state_path(&a.path).try_exists()?
                && load_repo_state(&a.path)?.sync_mode == RepoSyncMode::P2p
            {
                return Err(invalid("a P2P repository already exists here"));
            }
            a.p2p
        }
        Command::Clone(a) => a.p2p,
        Command::Backup {
            command: BackupCommand::Restore(a),
        } => {
            let mut header = [0; 8];
            match std::fs::File::open(&a.file)?.read_exact(&mut header) {
                Ok(()) => &header == ng_core::backup::COLD_BACKUP_V2_MAGIC,
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => false,
                Err(e) => return Err(e.into()),
            }
        }
        _ => match repo_path(cmd) {
            Some(p) if repo_state_path(p).try_exists()? => {
                load_repo_state(p)?.sync_mode == RepoSyncMode::P2p
            }
            _ => false,
        },
    })
}

fn pin(t: &mut PeerTicketPayload, s: &LocalRepoState) -> Result<(), CliError> {
    let anchor = epoch_bundle_hash(
        s.epochs
            .first()
            .ok_or_else(|| invalid("missing epoch zero"))?,
    );
    match (t.repo_id, t.epoch0_hash) {
        (None, None) => {
            t.repo_id = Some(s.repo_id);
            t.epoch0_hash = Some(anchor);
        }
        (Some(id), Some(hash)) if id == s.repo_id && hash == anchor => {}
        _ => return Err(invalid("ticket does not match repository or pinned root")),
    }
    Ok(())
}

fn edit_peers(
    command: &PeerCommand,
    registry: &PeerRegistry,
    s: &LocalRepoState,
) -> Result<String, CliError> {
    let mut peers = registry.load()?;
    let id = Some(s.repo_id);
    match command {
        PeerCommand::Add { ticket } => {
            let mut t = PeerTicketPayload::decode(ticket)?;
            pin(&mut t, s)?;
            let node = t.addr.id;
            peers.retain(|p| p.repo_id != id || p.addr.id != node);
            peers.push(t);
            registry.save(&peers)?;
            Ok(format!("peer added\nnode_id: {node}"))
        }
        PeerCommand::List => Ok(peers
            .iter()
            .filter(|p| p.repo_id == id)
            .map(|p| format!("node_id: {}", p.addr.id))
            .collect::<Vec<_>>()
            .join("\n")),
        PeerCommand::Remove { node_id } => {
            let count = peers.len();
            peers.retain(|p| p.repo_id != id || p.addr.id.to_string() != *node_id);
            if count == peers.len() {
                return Err(invalid("unknown peer"));
            }
            registry.save(&peers)?;
            Ok("peer removed".to_owned())
        }
    }
}

pub(super) async fn execute(
    cmd: Command,
    ctx: &CliContext,
    dir: &Path,
    loopback: bool,
) -> Result<String, CliError> {
    if let Command::Identity {
        command: IdentityCommand::Init(_),
    } = &cmd
    {
        if ctx.vault.load_root_public()?.is_some()
            || ctx.vault.load_device_identity()?.is_some()
            || LocalStore::new(dir).load_identity_public()?.is_some()
        {
            return Err(invalid(
                "an identity already exists; use it for ng repo init --p2p",
            ));
        }
        let (bundle, _) = init_identity_local(&ctx.vault, dir)?;
        return Ok(format!("offline identity initialized\npubkey_hash: {}\nreminder: run ng identity export-recovery --out <path>",hex_encode(&bundle.pubkey_hash)));
    }
    if let Command::Backup {
        command: BackupCommand::Restore(a),
    } = &cmd
    {
        if let Some(kit) = &a.recovery {
            let phrase = read_passphrase(ctx.passphrase_provider.as_ref()).await?;
            let bytes = std::fs::read(kit)?;
            let id = ng_p2p::restore_cold_backup_v2_with_kit(
                &a.file,
                &a.to,
                dir,
                &bytes,
                &phrase,
                ctx.approval_gate.as_ref(),
            )
            .await?;
            return Ok(format!(
                "P2P cold backup restored with recovery kit\nrepo_id: {id}"
            ));
        }
    }
    let registry = PeerRegistry(dir.to_owned());
    let state = repo_path(&cmd).map(load_repo_state).transpose()?;
    let mut peers = Vec::new();
    let policy = if let Some(s) = &state {
        if s.sync_mode != RepoSyncMode::P2p {
            return Err(invalid("expected a P2P repository"));
        }
        if let Command::P2p {
            command: P2pCommand::Peer { command },
            ..
        } = &cmd
        {
            return edit_peers(command, &registry, s);
        }
        for mut peer in registry
            .load()?
            .into_iter()
            .filter(|p| p.repo_id == Some(s.repo_id))
        {
            pin(&mut peer, s)?;
            peers.push(peer);
        }
        PinningPolicy::Allowlist([(s.repo_id, Some(epoch_bundle_hash(&s.epochs[0])))].into())
    } else if let Command::Clone(a) = &cmd {
        let t = PeerTicketPayload::decode(&a.source)?;
        let id = t
            .repo_id
            .ok_or_else(|| invalid("clone requires a repository ticket"))?;
        PinningPolicy::Allowlist([(id, t.epoch0_hash)].into())
    } else if matches!(
        &cmd,
        Command::Backup {
            command: BackupCommand::Restore(_),
        }
    ) {
        PinningPolicy::for_v2_restore()
    } else {
        PinningPolicy::open_with_quota()
    };
    let network = matches!(
        &cmd,
        Command::Clone(_)
            | Command::Fetch(_)
            | Command::Pull(_)
            | Command::P2p {
                command: P2pCommand::Sync | P2pCommand::Ticket { peer: None, .. },
                ..
            }
    );
    let mut cfg = P2pNodeConfig::persistent(dir)?;
    cfg.loopback_only = loopback || !network;
    let store = P2pRepoStore::open(dir, policy).await?;
    let node = P2pNode::start(cfg, store).await?;
    let client = P2pClient::new(node, dir, ctx.vault.clone(), ctx.approval_gate.clone())?;
    let result = run(&client, &cmd, state.as_ref(), &peers).await;
    let closed = client.node.shutdown().await;
    let output = result?;
    closed?;
    Ok(output)
}

async fn run(
    client: &P2pClient,
    cmd: &Command,
    state: Option<&LocalRepoState>,
    peers: &[PeerTicketPayload],
) -> Result<String, CliError> {
    match cmd {
        Command::Repo {
            command: RepoCommand::Init(a),
        } => {
            let policy = RepoPolicy {
                social_history: a.social_history.into(),
                code_history: a.code_history.into(),
                strict_human_presence: a.strict,
            };
            let id = client.init_repo(&a.path, &a.name, policy, None).await?;
            return Ok(format!(
                "P2P repository initialized\nrepo_id: {id}\nrepo_name: {}\nepoch: 0\npolicy: {}",
                safe(&a.name),
                format_policy(&policy)
            ));
        }
        Command::Clone(a) => {
            let id = client
                .clone_repo(&a.dir, &PeerTicketPayload::decode(&a.source)?)
                .await?;
            return Ok(format!("P2P repository cloned\nrepo_id: {id}"));
        }
        Command::Backup {
            command: BackupCommand::Restore(a),
        } => {
            let id = client.restore_cold_backup_v2(&a.file, &a.to).await?;
            return Ok(format!("P2P cold backup restored\nrepo_id: {id}"));
        }
        _ => {}
    }
    let path = repo_path(cmd).ok_or_else(|| invalid("expected P2P repository"))?;
    let state = state.ok_or_else(|| invalid("missing repository state"))?;
    let id = state.repo_id;
    let epochs = client.node.store().epochs(id).await?;
    if !epochs.starts_with(&state.epochs) {
        return Err(invalid(
            "repository history missing or inconsistent with local pins",
        ));
    }
    let latest = epochs.last().ok_or_else(|| invalid("empty epoch list"))?;
    match cmd {
        Command::P2p { command, .. } => control(client, command, path, latest, peers).await,
        Command::Repo {
            command: RepoCommand::Policy(a),
        } => {
            let patch = RepoPolicyPatch {
                social_history: a.social_history.map(Into::into),
                code_history: a.code_history.map(Into::into),
                strict_human_presence: a.strict.map(|s| matches!(s, OnOff::On)),
            };
            let policy = patch.apply(latest.policy);
            let epoch = if patch.is_empty() {
                latest.epoch
            } else {
                client.update_repo_policy(path, policy).await?
            };
            Ok(format!(
                "repo_id: {id}\nepoch: {epoch}\npolicy: {}",
                format_policy(&policy)
            ))
        }
        Command::Invite(a) => {
            if a.grant_social_history && latest.policy.social_history != SocialHistoryPolicy::Full {
                return Err(invalid(
                    "--grant-social-history requires social history full",
                ));
            }
            let bundle = load_invite_bundle(&a.member_bundle_path)?;
            let epoch = client
                .invite_member_with_options(path, &bundle, a.role.into(), a.grant_social_history)
                .await?;
            Ok(format!(
                "member invited\nrepo_id: {id}\nepoch: {epoch}\npubkey_hash: {}",
                hex_encode(&bundle.pubkey_hash())
            ))
        }
        Command::Member {
            command: MemberCommand::Revoke(a),
        } => {
            let epoch = client
                .revoke_member(path, parse_pubkey_hash_hex(&a.pubkey_hash)?)
                .await?;
            Ok(format!("member revoked\nepoch: {epoch}"))
        }
        Command::Push(a) => {
            let seq = client.push(path, None).await?;
            if let Some(message) = &a.message {
                let head = ng_vcs::inspect_repo_status(path)
                    .map_err(CoreError::from)?
                    .head_oid;
                client
                    .send_social_event(path, note(message, head), None)
                    .await?;
            }
            Ok(format!("P2P manifest recorded locally\nrepo_id: {id}\nmanifest_seq: {seq}\nrun ng p2p sync to publish"))
        }
        Command::Ping(a) => {
            let seq = client
                .send_social_event(path, note(&a.message, a.commit.clone()), None)
                .await?;
            Ok(format!(
                "P2P message recorded locally\nseq: {seq}\nrun ng p2p sync to publish"
            ))
        }
        Command::Feed(_) => {
            let mut lines = vec![];
            let mut items = client.read_verified_feed(path).await?;
            ng_core::chat::project(&mut items);
            let visibility = ng_core::chat_visibility(&items);
            for item in items {
                let body = match item.payload.kind {
                    SocialEventKind::CommitPing {
                        message,
                        commit_oid,
                        ..
                    } => format!("commit {commit_oid} {message}"),
                    SocialEventKind::ChatNote { .. }
                        if visibility
                            .get(&item.event_hash)
                            .is_some_and(|change| change.hidden) =>
                    {
                        "[message hidden]".into()
                    }
                    SocialEventKind::ChatNote { message, .. } => message,
                    SocialEventKind::ChatVisibility { .. }
                    | SocialEventKind::TaskLabels { .. }
                    | SocialEventKind::ChatChannels { .. }
                    | SocialEventKind::InviteLifecycle { .. }
                    | SocialEventKind::PrivateChannelEpoch { .. }
                    | SocialEventKind::PrivateChannelMessage { .. }
                    | SocialEventKind::PrivateChannelCarry { .. }
                    | SocialEventKind::AttachmentMessage { .. }
                    | SocialEventKind::PrivateChannelAttachment { .. }
                    | SocialEventKind::ProfileAvatar { .. } => continue,
                    SocialEventKind::ReviewComment {
                        file_path, body, ..
                    } => format!("review {file_path} {body}"),
                };
                lines.push(format!(
                    "{} {} {}",
                    item.payload.created_at_unix,
                    safe(&item.payload.author_display_hint),
                    safe(&body)
                ));
            }
            Ok(lines.join("\n"))
        }
        Command::Fetch(_) | Command::Pull(_) => {
            if peers.is_empty() {
                return Err(invalid("no configured peer"));
            }
            let remote_ref = match cmd {
                Command::Pull(a) => Some(
                    a.remote_ref
                        .as_deref()
                        .ok_or_else(|| invalid("select a ref from ng fetch with --remote-ref"))?,
                ),
                _ => None,
            };
            let (reachable, _, warnings) = sync_from_peers(&client.node, peers, false).await;
            if reachable.is_empty() {
                return Err(invalid(&format!(
                    "all peers failed to sync: {}",
                    safe(&warnings.join("; "))
                )));
            }
            let mut out = if let Some(remote) = remote_ref {
                let outcome = client.checkout_remote_ref(path, remote).await?;
                format!("P2P pull complete\nnew_head: {}", safe(&outcome.new_head))
            } else {
                let refs = client.materialize_local(path).await?;
                refs.iter()
                    .map(|(name, oid)| format!("{} {}", safe(name), safe(oid)))
                    .collect::<Vec<_>>()
                    .join("\n")
            };
            append_warnings(&mut out, &warnings);
            Ok(out)
        }
        Command::Backup {
            command: BackupCommand::Export(a),
        } => {
            client.export_cold_backup_v2(path, &a.out).await?;
            Ok(format!(
                "P2P cold backup exported\nrepo_id: {id}\nversion: 2"
            ))
        }
        Command::Backup {
            command: BackupCommand::Snapshot(_),
        } => Err(invalid(
            "server snapshots are unavailable for P2P repositories; use backup export",
        )),
        _ => Err(invalid("unsupported P2P command")),
    }
}

fn append_warnings(out: &mut String, warnings: &[String]) {
    for warning in warnings {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str(&format!("warning: {}", safe(warning)));
    }
}

async fn sync_from_peers<'a>(
    node: &P2pNode,
    peers: &'a [PeerTicketPayload],
    allow_empty: bool,
) -> (Vec<&'a PeerTicketPayload>, usize, Vec<String>) {
    let mut reachable = Vec::new();
    let mut pulled_ok = 0usize;
    let mut warnings = Vec::new();
    for t in peers {
        match node.sync_repo_with_peer(t).await {
            Ok(()) => {
                pulled_ok += 1;
                reachable.push(t);
            }
            Err(P2pError::NotFound) if allow_empty => reachable.push(t),
            Err(e) => warnings.push(format!("pull {}: {e}", t.addr.id)),
        }
    }
    (reachable, pulled_ok, warnings)
}

fn note(message: &str, commit: Option<String>) -> SocialEventKind {
    match commit {
        Some(commit_oid) => SocialEventKind::CommitPing {
            message: message.into(),
            commit_oid,
            changed_files_count: 0,
            mentions: vec![],
        },
        None => SocialEventKind::ChatNote {
            message: message.into(),
            mentions: vec![],
        },
    }
}

async fn control(
    client: &P2pClient,
    cmd: &P2pCommand,
    path: &Path,
    latest: &ng_crypto::EpochBundle,
    peers: &[PeerTicketPayload],
) -> Result<String, CliError> {
    let id = latest.repo_id;
    let node = &client.node;
    let store = node.store();
    match cmd {
        P2pCommand::Status => {
            let records = store.count(id).await?;
            let pinned = node
                .ticket(Some(id))
                .await?
                .epoch0_hash
                .ok_or_else(|| invalid("missing root"))?;
            Ok(format!("node_id: {}\nrepo_id: {id}\nepoch0_hash: {}\nepoch: {}\nrecords: {records}\npeers: {}",node.node_id(),hex_encode(&pinned),latest.epoch,peers.len()))
        }
        P2pCommand::Ticket { listen, peer } => {
            let ticket = if let Some(node_id) = peer {
                peers
                    .iter()
                    .find(|t| t.addr.id.to_string() == *node_id)
                    .ok_or_else(|| invalid("unknown peer"))?
                    .encode()?
            } else {
                client.prepare_project_ticket(path).await?;
                node.wait_for_relay().await;
                node.ticket(Some(id)).await?.encode()?
            };
            if *listen {
                println!("ticket: {ticket}");
                io::stdout().flush()?;
                tokio::signal::ctrl_c().await?;
                return Ok("listener stopped".into());
            }
            Ok(format!("ticket: {ticket}"))
        }
        P2pCommand::Sync => {
            if peers.is_empty() {
                return Err(invalid("no peers configured; run ng p2p peer add <ticket>"));
            }
            // Pull all existing records before relaying to any peers. A new blind seed
            // has an empty journal until we push our locally pinned epoch zero.
            let (reachable, pulled_ok, mut warnings) = sync_from_peers(node, peers, true).await;
            let mut push_ok = 0usize;
            for t in &reachable {
                match node.push_to_peer(t).await {
                    Ok(()) => push_ok += 1,
                    Err(e) => warnings.push(format!("push {}: {e}", t.addr.id)),
                }
            }
            if pulled_ok == 0 && push_ok == 0 {
                return Err(invalid(&format!(
                    "all peers failed to sync: {}",
                    safe(&warnings.join("; "))
                )));
            }
            client.materialize_local(path).await?;
            let mut out = format!(
                "P2P sync complete\nrepo_id: {id}\npeers: {push_ok}/{}\nrecords: {}",
                peers.len(),
                store.count(id).await?
            );
            append_warnings(&mut out, &warnings);
            Ok(out)
        }
        P2pCommand::Equivocations => {
            let mut lines = vec![];
            for i in 0..store.count(id).await? {
                let (_, blob) = store.record_id(id, i).await?;
                if blob {
                    continue;
                }
                if let Record::Proof(proof) = store.record(id, i).await? {
                    let kind = match &proof {
                        ng_p2p::EquivocationProof::EpochConflict(..) => "epoch",
                        ng_p2p::EquivocationProof::SocialConflict(..) => "social",
                        ng_p2p::EquivocationProof::ManifestConflict(..) => "manifest",
                    };
                    if let Some(stream) = proof.stream() {
                        lines.push(format!(
                            "{kind} epoch={} author={} device={} quarantined={}",
                            proof.epoch(),
                            hex_encode(&stream.author_pubkey_hash),
                            stream.device_id,
                            store.quarantined(id, stream).await?
                        ));
                    } else {
                        lines.push(format!("{kind} epoch={} quarantined=true", proof.epoch()));
                    }
                }
            }
            Ok(format!(
                "equivocations: {}\n{}",
                lines.len(),
                lines.join("\n")
            ))
        }
        P2pCommand::Peer { .. } => {
            unreachable!("registry-only operations are handled before starting a node")
        }
    }
}
