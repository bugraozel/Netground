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

#[tokio::test]
async fn allowlist_and_pin_reject_before_signature_verification() -> P2pResult<()> {
    let dir = tempfile::tempdir()?;
    let id = Uuid::new_v4();
    let root = UserRootIdentity::generate();
    let dev = DeviceIdentity::generate();
    let (mut forged, _, _) = create_initial_epoch(id, &root, &dev, RepoPolicy::default())?;
    forged.signature.ed25519_sig[0] ^= 0xff;
    let empty_allowlist = P2pRepoStore::open(
        &dir.path().join("deny"),
        PinningPolicy::Allowlist(Default::default()),
    )
    .await?;
    assert!(matches!(
        empty_allowlist.push(Record::Epoch(forged.clone())).await,
        Err(P2pError::Denied)
    ));
    let wrong_pin = [0xaa; 32];
    let pinned = P2pRepoStore::open(
        &dir.path().join("pin"),
        PinningPolicy::Allowlist([(id, Some(wrong_pin))].into()),
    )
    .await?;
    assert!(matches!(
        pinned.push(Record::Epoch(forged)).await,
        Err(P2pError::Denied)
    ));
    Ok(())
}

#[tokio::test]
async fn failed_blob_insert_cleans_up_new_ciphertext_files() -> P2pResult<()> {
    let dir = tempfile::tempdir()?;
    let id = Uuid::new_v4();
    let root = UserRootIdentity::generate();
    let dev = DeviceIdentity::generate();
    let (e0, key, _) = create_initial_epoch(id, &root, &dev, RepoPolicy::default())?;
    let store = P2pRepoStore::open(dir.path(), PinningPolicy::open_with_quota()).await?;
    store.push(Record::Epoch(e0)).await?;
    let opts = sqlx::sqlite::SqliteConnectOptions::new().filename(dir.path().join("p2p.sqlite"));
    let db = sqlx::SqlitePool::connect_with(opts).await?;
    sqlx::query(
        "CREATE TRIGGER fail_blob_journal BEFORE INSERT ON journal WHEN NEW.kind='blob' \
         BEGIN SELECT RAISE(ABORT, 'inject failure'); END;",
    )
    .execute(&db)
    .await?;
    db.close().await;
    let stream = StreamId {
        author_pubkey_hash: root.pubkey_hash(),
        device_id: dev.device_id,
    };
    let chunks = split_and_encrypt_pack(id, &key, b"rollback-me")?.1;
    assert!(store
        .push(Record::Blobs(SignedBlobBatch::sign(
            id,
            stream,
            chunks,
            &dev.signing
        )?))
        .await
        .is_err());
    let blob_dir = dir.path().join("p2p-blobs").join(id.to_string());
    let entries: Vec<_> = std::fs::read_dir(&blob_dir)?.collect();
    assert!(
        entries.is_empty(),
        "expected orphaned .bin files to be cleaned up, found {}",
        entries.len()
    );
    assert_eq!(store.count(id).await?, 1);
    Ok(())
}

#[tokio::test]
async fn attachment_blob_pages_are_enforced_against_repo_quota() -> P2pResult<()> {
    use ng_crypto::{seal_attachment_chunks, AttachmentScopeKey};

    let dir = tempfile::tempdir()?;
    let id = Uuid::new_v4();
    let root = UserRootIdentity::generate();
    let dev = DeviceIdentity::generate();
    let (e0, _, soc_key) = create_initial_epoch(id, &root, &dev, RepoPolicy::default())?;
    let policy = PinningPolicy::OpenWithQuota {
        max_repos: 64,
        max_repo_bytes: 64 * 1024,
        max_total_bytes: 128 * 1024,
    };
    let store = P2pRepoStore::open(dir.path(), policy).await?;
    store.push(Record::Epoch(e0)).await?;
    let stream = StreamId {
        author_pubkey_hash: root.pubkey_hash(),
        device_id: dev.device_id,
    };

    // Small attachment fits within quota.
    let (_, small_raw) = seal_attachment_chunks(
        id,
        0,
        "genel",
        "small.txt",
        AttachmentScopeKey::Social(&soc_key),
        b"small-encrypted-payload",
    )?;
    let small_chunks: Vec<EncryptedBlobChunk> = small_raw
        .into_iter()
        .map(|(blob_id, envelope)| EncryptedBlobChunk {
            blob_id,
            epoch: 0,
            envelope,
        })
        .collect();
    store
        .push(Record::Blobs(SignedBlobBatch::sign(
            id,
            stream,
            small_chunks,
            &dev.signing,
        )?))
        .await?;

    // Large attachment exceeds 64 KiB quota and must be rejected.
    let big_bytes = vec![0x42u8; 128 * 1024];
    let (_, big_raw) = seal_attachment_chunks(
        id,
        0,
        "genel",
        "big.bin",
        AttachmentScopeKey::Social(&soc_key),
        &big_bytes,
    )?;
    let big_chunks: Vec<EncryptedBlobChunk> = big_raw
        .into_iter()
        .map(|(blob_id, envelope)| EncryptedBlobChunk {
            blob_id,
            epoch: 0,
            envelope,
        })
        .collect();
    assert!(matches!(
        store
            .push(Record::Blobs(SignedBlobBatch::sign(
                id,
                stream,
                big_chunks,
                &dev.signing,
            )?))
            .await,
        Err(P2pError::Quota)
    ));
    Ok(())
}
