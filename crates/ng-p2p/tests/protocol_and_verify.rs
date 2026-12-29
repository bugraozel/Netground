use ng_crypto::*;
use ng_p2p::*;
use ng_vcs::*;
use uuid::Uuid;

#[test]
fn blind_verification_rejects_tampering_and_wrong_role() {
    let root = UserRootIdentity::generate();
    let dev = DeviceIdentity::generate();
    let id = Uuid::new_v4();
    let (mut epoch, key, _) = create_initial_epoch(id, &root, &dev, RepoPolicy::default()).unwrap();
    verify_epoch(&epoch, None).unwrap();
    let stream = StreamId {
        author_pubkey_hash: root.pubkey_hash(),
        device_id: dev.device_id,
    };
    let (_, chunks) = split_and_encrypt_pack(id, &key, &vec![1; MAX_CHUNK_BYTES]).unwrap();
    let mut page = SignedBlobBatch::sign(id, stream, chunks, &dev.signing).unwrap();
    verify_blobs(&page, &epoch).unwrap();
    let bytes = postcard::to_stdvec(&page).unwrap();
    assert!(bytes.len() > MAX_CONTROL_RPC_BYTES && bytes.len() < MAX_BLOB_RPC_BYTES);
    page.chunks[0].envelope.nonce[1] ^= 1;
    assert!(verify_blobs(&page, &epoch).is_err());
    page.chunks[0].envelope.nonce[1] ^= 1;
    epoch.members[0].role = Role::ReadOnly;
    assert!(verify_blobs(&page, &epoch).is_err());
    assert!(verify_epoch(&epoch, None).is_err());
}

#[test]
fn tickets_pin_both_fields_and_reject_trailing_bytes() {
    let addr = iroh::EndpointAddr::new(iroh::SecretKey::from_bytes(&[42; 32]).public())
        .with_ip_addr("127.0.0.1:8300".parse().unwrap());
    let mut ticket = PeerTicketPayload {
        addr,
        repo_id: Some(Uuid::new_v4()),
        epoch0_hash: Some([9; 32]),
    };
    let encoded = ticket.encode().unwrap();
    assert!(encoded.starts_with("ngp2p1:"));
    assert_eq!(PeerTicketPayload::decode(&encoded).unwrap(), ticket);
    assert!(PeerTicketPayload::decode(&format!("{encoded}AAAA")).is_err());
    ticket.epoch0_hash = None;
    assert!(ticket.encode().is_err());
    ticket.repo_id = None;
    assert!(ticket.encode().is_ok());
}

#[test]
fn streams_bind_device_and_conflicts_require_two_valid_writes() {
    let root = UserRootIdentity::generate();
    let dev = DeviceIdentity::generate();
    let id = Uuid::new_v4();
    let (epoch, key, social) =
        create_initial_epoch(id, &root, &dev, RepoPolicy::default()).unwrap();
    let payload = ManifestPayload {
        repo_name: "demo".into(),
        refs: Default::default(),
        pack_manifest: vec![],
    };
    let make = || P2pManifestEnvelope {
        device_id: dev.device_id,
        manifest: create_signed_manifest(
            id,
            &key,
            1,
            None,
            &payload,
            &dev.signing,
            root.pubkey_hash(),
        )
        .unwrap(),
    };
    let first = make();
    let mut second = make();
    verify_manifest(&first, &epoch).unwrap();
    let chain = [epoch];
    let check = |item| {
        verify_proof(
            &EquivocationProof::ManifestConflict(first.clone(), item),
            &chain,
        )
    };
    check(second.clone()).unwrap();
    assert!(check(first.clone()).is_err());
    second.device_id = Uuid::new_v4();
    assert!(verify_manifest(&second, &chain[0]).is_err());
    assert!(check(second).is_err());
    let mut item = make();
    item.manifest.signature.mldsa_sig[0] ^= 1;
    assert!(check(item).is_err());

    let payload = ng_social::SocialEventPayload {
        author_display_hint: "alice".into(),
        created_at_unix: 2,
        kind: ng_social::SocialEventKind::ChatNote {
            message: "hi".into(),
            mentions: vec![],
        },
    };
    let make = || P2pSocialEnvelope {
        device_id: dev.device_id,
        event: ng_social::create_signed_event(
            id,
            &social,
            1,
            None,
            &payload,
            &dev.signing,
            root.pubkey_hash(),
        )
        .unwrap(),
    };
    verify_social(&make(), &chain[0]).unwrap();

    let moderation = P2pSocialEnvelope {
        device_id: dev.device_id,
        event: ng_social::create_signed_event(
            id,
            &social,
            2,
            Some(make().event.event_hash()),
            &ng_social::SocialEventPayload {
                kind: ng_social::SocialEventKind::ChatVisibility {
                    target: [42; 32],
                    generation: 1,
                    hidden: true,
                },
                ..payload.clone()
            },
            &dev.signing,
            root.pubkey_hash(),
        )
        .unwrap(),
    };
    let mut author_epoch = chain[0].clone();
    author_epoch.members[0].role = ng_crypto::Role::Member;
    assert!(verify_social(&moderation, &author_epoch).is_err());
    author_epoch.members[0].role = ng_crypto::Role::ReadOnly;
    assert!(verify_social(&moderation, &author_epoch).is_err());
    author_epoch.members[0].role = ng_crypto::Role::Moderator;
    verify_social(&moderation, &author_epoch).unwrap();

    verify_proof(&EquivocationProof::SocialConflict(make(), make()), &chain).unwrap();
}

#[test]
fn random_nonce_is_not_a_blob_conflict_and_pages_are_bounded() {
    let root = UserRootIdentity::generate();
    let dev = DeviceIdentity::generate();
    let id = Uuid::new_v4();
    let (epoch, key, _) = create_initial_epoch(id, &root, &dev, RepoPolicy::default()).unwrap();
    let stream = StreamId {
        author_pubkey_hash: root.pubkey_hash(),
        device_id: dev.device_id,
    };
    let make = || {
        split_and_encrypt_pack(id, &key, b"identical")
            .unwrap()
            .1
            .pop()
            .unwrap()
    };
    let (a, b) = (make(), make());
    assert_eq!(a.blob_id, b.blob_id);
    assert_ne!(ciphertext_hash(&a), ciphertext_hash(&b));
    let sign = |chunks| SignedBlobBatch::sign(id, stream, chunks, &dev.signing);
    assert!(sign(vec![a.clone(); MAX_BLOBS_PER_PAGE + 1]).is_err());
    assert!(sign(vec![]).is_err());
    for item in [a, b] {
        verify_blobs(&sign(vec![item]).unwrap(), &epoch).unwrap();
    }
}

#[test]
fn quotas_fail_closed_and_do_not_wrap() {
    let repo = Uuid::new_v4();
    let gate = LocalPolicyGate::new(PinningPolicy::default());
    assert!(gate.check(repo, [8; 32], 0, None, 0, 1).is_err());
    let gate = LocalPolicyGate::new(PinningPolicy::Allowlist([(repo, Some([8; 32]))].into()));
    assert!(gate.check(repo, [7; 32], 0, None, 0, 1).is_err());
    gate.check(repo, [8; 32], 0, None, 0, 1).unwrap();
    let gate = LocalPolicyGate::new(PinningPolicy::OpenWithQuota {
        max_repos: 1,
        max_repo_bytes: 5,
        max_total_bytes: 7,
    });
    gate.check(repo, [8; 32], 1, Some(4), 6, 1).unwrap();
    assert!(gate.check(repo, [8; 32], 1, None, 0, 1).is_err());
    assert!(gate.check(repo, [8; 32], 1, Some(4), 4, 2).is_err());
    assert!(gate.check(repo, [8; 32], 1, Some(3), 6, 2).is_err());
    assert!(gate.check(repo, [8; 32], 1, Some(1), u64::MAX, 1).is_err());
}
