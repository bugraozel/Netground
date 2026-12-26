use ng_crypto::*;
use ng_p2p::*;
use ng_vcs::*;
use uuid::Uuid;

#[tokio::test]
async fn per_device_chain_revocation_and_quota() -> P2pResult<()> {
    let dir = tempfile::tempdir()?;
    let id = Uuid::new_v4();
    let root = UserRootIdentity::generate();
    let a = DeviceIdentity::generate();
    let b = DeviceIdentity::generate();
    let policy = RepoPolicy {
        social_history: SocialHistoryPolicy::FromJoin,
        code_history: CodeHistoryPolicy::Full,
        strict_human_presence: false,
    };
    let (e0, _, _) = create_initial_epoch(id, &root, &a, policy)?;
    let open = |n| PinningPolicy::OpenWithQuota {
        max_repos: 1,
        max_repo_bytes: n,
        max_total_bytes: n,
    };
    let small = P2pRepoStore::open(&dir.path().join("small"), open(1)).await?;
    assert!(small.push(Record::Epoch(e0.clone())).await.is_err());
    let store = P2pRepoStore::open(dir.path(), open(10_000_000)).await?;
    store.push(Record::Epoch(e0.clone())).await?;
    let mut members = e0.members.clone();
    members[0].devices.push(b.public_bundle());
    let (e1, key, _) = rotate_epoch(
        &e0,
        &[],
        &[],
        members,
        policy,
        &a.signing,
        root.pubkey_hash(),
        &[],
    )?;
    store.push(Record::Epoch(e1.clone())).await?;
    let stream = |d: &DeviceIdentity| StreamId {
        author_pubkey_hash: root.pubkey_hash(),
        device_id: d.device_id,
    };
    let manifest = |d: &DeviceIdentity, name: &str| {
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
    let first = manifest(&a, "a");
    store.push(first.clone()).await?;
    store.push(first).await?;
    store.push(manifest(&b, "b")).await?;
    for d in [&a, &b] {
        let chunks = split_and_encrypt_pack(id, &key, b"same")?.1;
        store
            .push(Record::Blobs(SignedBlobBatch::sign(
                id,
                stream(d),
                chunks,
                &d.signing,
            )?))
            .await?;
    }
    let mut c = store.chunk(id, key.compute_blob_id(b"same")).await?;
    c.blob_id = [3; 32];
    assert!(store
        .push(Record::Blobs(SignedBlobBatch::sign(
            id,
            stream(&a),
            vec![c],
            &a.signing
        )?))
        .await
        .is_err());
    assert_eq!(
        store.chunk(id, key.compute_blob_id(b"same")).await?.blob_id,
        key.compute_blob_id(b"same")
    );
    assert!(matches!(
        store.push(manifest(&b, "fork")).await,
        Err(P2pError::Equivocation)
    ));
    assert!(store.quarantined(id, stream(&b)).await?);
    assert!(!store.quarantined(id, stream(&a)).await?);
    let (e2, _, _) = rotate_epoch(
        &e1,
        &[],
        &[],
        e0.members,
        policy,
        &a.signing,
        root.pubkey_hash(),
        &[],
    )?;
    store.push(Record::Epoch(e2)).await?;
    assert!(!store.quarantined(id, stream(&b)).await?);
    assert!(matches!(
        store.push(manifest(&b, "stale")).await,
        Err(P2pError::StaleEpoch { latest_epoch: 2 })
    ));
    Ok(())
}
