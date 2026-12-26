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
