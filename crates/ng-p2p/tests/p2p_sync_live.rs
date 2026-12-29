use iroh::{endpoint::presets, Endpoint, RelayMode};
use ng_crypto::*;
use ng_p2p::*;
use ng_vcs::*;
use std::time::Duration;
use uuid::Uuid;

async fn node(dir: &std::path::Path) -> P2pResult<P2pNode> {
    let store = P2pRepoStore::open(dir, PinningPolicy::open_with_quota()).await?;
    P2pNode::start(P2pNodeConfig::loopback(), store).await
}

#[tokio::test]
async fn pending_chat_does_not_block_the_stream_after_role_change() -> P2pResult<()> {
    use ng_social::{create_signed_event, SocialEventKind, SocialEventPayload};

    let dir = tempfile::tempdir()?;
    let sender = node(&dir.path().join("sender")).await?;
    let peer = node(&dir.path().join("peer")).await?;
    let id = Uuid::new_v4();
    let admin = UserRootIdentity::generate();
    let admin_device = DeviceIdentity::generate();
    let member = UserRootIdentity::generate();
    let device = DeviceIdentity::generate();
    let policy = RepoPolicy::default();
    let (e0, _, _) = create_initial_epoch(id, &admin, &admin_device, policy)?;
    let mut members = e0.members.clone();
    members.push(MemberEntry::from_identities(&member, &device, Role::Member));
    let (e1, vcs1, key1) = rotate_epoch(
        &e0,
        &[],
        &[],
        members.clone(),
        policy,
        &admin_device.signing,
        admin.pubkey_hash(),
        &[],
    )?;
    members.last_mut().unwrap().role = Role::Moderator;
    let (e2, vcs2, key2) = rotate_epoch(
        &e1,
        &[],
        &[],
        members,
        policy,
        &admin_device.signing,
        admin.pubkey_hash(),
        &[],
    )?;
    for node in [&sender, &peer] {
        node.store().push(Record::Epoch(e0.clone())).await?;
        node.store().push(Record::Epoch(e1.clone())).await?;
    }
    let signed_chat = |author: &UserRootIdentity,
                       signer: &DeviceIdentity,
                       key,
                       seq,
                       prev,
                       message: &str|
     -> P2pResult<_> {
        Ok(Record::Social(P2pSocialEnvelope {
            device_id: signer.device_id,
            event: create_signed_event(
                id,
                key,
                seq,
                prev,
                &SocialEventPayload {
                    author_display_hint: String::new(),
                    created_at_unix: 1,
                    kind: SocialEventKind::ChatNote {
                        message: message.into(),
                        mentions: vec![],
                    },
                },
                &signer.signing,
                author.pubkey_hash(),
            )?,
        }))
    };
    let chat = |key, seq, prev, message| signed_chat(&member, &device, key, seq, prev, message);
    let unrelated = signed_chat(
        &admin,
        &admin_device,
        &key1,
        1,
        None,
        "queued administrator chat",
    )?;
    let queued = chat(&key1, 1, None, "queued before role change")?;
    let Record::Social(old) = &queued else {
        unreachable!()
    };
    let next = chat(&key1, 2, Some(old.event.event_hash()), "also queued")?;
    let Record::Social(second) = &next else {
        unreachable!()
    };
    let current = chat(
        &key2,
        3,
        Some(second.event.event_hash()),
        "posted after role change",
    )?;
    sender.store().push(unrelated.clone()).await?;
    sender.store().push(queued.clone()).await?;
    sender.store().push(next.clone()).await?;
    let stream = StreamId {
        author_pubkey_hash: admin.pubkey_hash(),
        device_id: admin_device.device_id,
    };
    let (chunk_ids, chunks) = split_and_encrypt_pack(id, &vcs1, b"queued pack")?;
    let payload = ManifestPayload {
        repo_name: "role-change".into(),
        refs: Default::default(),
        pack_manifest: vec![PackRecord {
            pack_id: [1; 32],
            epoch: e1.epoch,
            chunk_ids,
        }],
    };
    let manifest = |key, seq, prev| -> P2pResult<_> {
        Ok(P2pManifestEnvelope {
            device_id: admin_device.device_id,
            manifest: create_signed_manifest(
                id,
                key,
                seq,
                prev,
                &payload,
                &admin_device.signing,
                admin.pubkey_hash(),
            )?,
        })
    };
    let old_manifest = manifest(&vcs1, 1, None)?;
    let new_manifest = manifest(&vcs2, 2, Some(old_manifest.manifest.state_hash()))?;
    for page in SignedBlobBatch::sign_pages(id, stream, &chunks, &admin_device.signing)? {
        sender.store().push(Record::Blobs(page)).await?;
    }
    sender
        .store()
        .push(Record::Manifest(old_manifest.clone()))
        .await?;
    for node in [&sender, &peer] {
        node.store().push(Record::Epoch(e2.clone())).await?;
    }
    sender.store().push(current.clone()).await?;
    let ticket = peer.ticket(Some(id)).await?;
    assert!(matches!(
        sender.push_record(&ticket, queued.clone()).await,
        Err(P2pError::StaleEpoch { latest_epoch: 2 })
    ));
    assert_eq!(peer.store().social_count(id).await?, 0);
    let client = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .bind()
        .await
        .unwrap();
    let connection = client
        .connect(ticket.addr.clone(), NETGROUND_P2P_ALPN)
        .await
        .unwrap();
    let fork = chat(&key1, 1, None, "unrelated signed branch")?;
    for records in [vec![queued.clone()], vec![fork, next.clone()]] {
        let (mut send, mut receive) = connection.open_bi().await.unwrap();
        send.write_all(&[1]).await.unwrap();
        send.write_all(&postcard::to_stdvec(&P2pRequest::PushHistory {
            records,
            continuation: current.clone(),
        })?)
        .await
        .unwrap();
        send.finish().unwrap();
        let reply = receive.read_to_end(256).await.unwrap();
        assert_eq!(
            postcard::from_bytes::<P2pResponse>(&reply[1..])?,
            P2pResponse::Error("denied".into())
        );
        assert_eq!(peer.store().social_count(id).await?, 0);
    }
    client.close().await;
    assert!(matches!(
        sender.push_to_peer(&ticket).await,
        Err(P2pError::StaleEpoch { latest_epoch: 2 })
    ));
    assert_eq!(
        peer.store().metadata_records(id).await?,
        vec![queued, next, current]
    );
    let Record::Social(prior) = &unrelated else {
        unreachable!()
    };
    sender
        .store()
        .push(signed_chat(
            &admin,
            &admin_device,
            &key2,
            2,
            Some(prior.event.event_hash()),
            "current administrator chat",
        )?)
        .await?;
    sender
        .store()
        .push(Record::Manifest(new_manifest.clone()))
        .await?;
    sender.push_to_peer(&ticket).await?;
    sender.push_to_peer(&ticket).await?;
    assert_eq!(peer.store().social_count(id).await?, 5);
    let manifests = peer
        .store()
        .metadata_records(id)
        .await?
        .into_iter()
        .filter_map(|record| match record {
            Record::Manifest(manifest) => Some(manifest),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(manifests, vec![old_manifest, new_manifest]);
    for chunk in &chunks {
        assert_eq!(peer.store().chunk(id, chunk.blob_id).await?, *chunk);
    }
    sender.shutdown().await?;
    peer.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn loopback_paginated_sync_proof_and_gossip() -> P2pResult<()> {
    let dir = tempfile::tempdir()?;
    let a = node(&dir.path().join("a")).await?;
    let b = node(&dir.path().join("b")).await?;
    let c = node(&dir.path().join("c")).await?;
    let root = UserRootIdentity::generate();
    let d = DeviceIdentity::generate();
    let id = Uuid::new_v4();
    let stream = StreamId {
        author_pubkey_hash: root.pubkey_hash(),
        device_id: d.device_id,
    };
    let (epoch, key, _) = create_initial_epoch(id, &root, &d, RepoPolicy::default())?;
    a.store().push(Record::Epoch(epoch)).await?;
    let raw: Vec<_> = (0..9u8).flat_map(|n| vec![n; MAX_CHUNK_BYTES]).collect();
    let (_, chunks) = split_and_encrypt_pack(id, &key, &raw)?;
    for page in SignedBlobBatch::sign_pages(id, stream, &chunks, &d.signing)? {
        a.store().push(Record::Blobs(page)).await?;
    }
    let ta = a.ticket(Some(id)).await?;
    let mut tb = b.ticket(None).await?;
    tb.repo_id = Some(id);
    tb.epoch0_hash = ta.epoch0_hash;
    let mut spoof = ta.clone();
    spoof.epoch0_hash = Some([0; 32]);
    assert!(c.sync_repo_with_peer(&spoof).await.is_err());
    assert_eq!(c.store().count(id).await?, 0);
    a.push_to_peer(&tb).await?;
    a.push_to_peer(&tb).await?;
    assert_eq!(b.store().count(id).await?, 3);
    c.sync_repo_with_peer(&tb).await?;
    for item in &chunks {
        assert_eq!(c.store().chunk(id, item.blob_id).await?, *item);
    }
    a.join_repo_topic(id, &[]).await?;
    let mut rx = a.subscribe_events();
    b.join_repo_topic(id, std::slice::from_ref(&ta.addr))
        .await?;
    let update = GossipAnnouncement::Updated { repo_id: id };
    b.broadcast_announcement(update).await?;
    let received = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, P2pEvent::Announcement(update));
    let manifest = |name: &str| {
        Record::Manifest(P2pManifestEnvelope {
            device_id: d.device_id,
            manifest: create_signed_manifest(
                id,
                &key,
                1,
                None,
                &ManifestPayload {
                    repo_name: name.into(),
                    refs: Default::default(),
                    pack_manifest: vec![],
                },
                &d.signing,
                root.pubkey_hash(),
            )
            .unwrap(),
        })
    };
    a.push_record(&tb, manifest("first")).await?;
    assert!(matches!(
        a.push_record(&tb, manifest("fork")).await,
        Err(P2pError::Equivocation)
    ));
    c.sync_repo_with_peer(&tb).await?;
    assert!(c.store().quarantined(id, stream).await?);
    for n in [&a, &b, &c] {
        n.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
async fn oversized_control_stream_closed_before_storage() -> P2pResult<()> {
    let dir = tempfile::tempdir()?;
    let a = node(dir.path()).await?;
    let id = Uuid::new_v4();
    let client = Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .clear_ip_transports()
        .bind_addr("127.0.0.1:0")
        .unwrap()
        .bind()
        .await
        .unwrap();
    let conn = client
        .connect(a.ticket(None).await?.addr, NETGROUND_P2P_ALPN)
        .await
        .unwrap();
    let (mut send, mut recv) = conn.open_bi().await.unwrap();
    let mut bytes = vec![0];
    bytes.extend(postcard::to_stdvec(&P2pRequest::GetRepoSummary {
        repo_id: id,
    })?);
    bytes.resize(MAX_CONTROL_RPC_BYTES + 2, 0);
    let _ = send.write_all(&bytes).await;
    let _ = send.finish();
    let reply = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(256))
        .await
        .unwrap();
    assert!(reply.is_err() || reply.unwrap().is_empty());
    assert_eq!(a.store().count(id).await?, 0);
    client.close().await;
    a.shutdown().await?;
    Ok(())
}
