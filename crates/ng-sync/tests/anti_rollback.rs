use std::collections::BTreeMap;

use ng_crypto::{HybridSigningKeypair, SocialEpochKey, VcsEpochKey};
use ng_social::{create_signed_event, SignedSocialEvent, SocialEventKind, SocialEventPayload};
use ng_sync::{auth_challenge_message, LocalStatePin, SyncError, AUTH_CHALLENGE_SIG_DOMAIN};
use ng_vcs::{create_signed_manifest, ManifestPayload, SignedManifest};
use uuid::Uuid;

fn make_manifest(
    repo_id: Uuid,
    key: &VcsEpochKey,
    seq: u64,
    prev_state_hash: Option<[u8; 32]>,
    repo_name: &str,
    signer: &HybridSigningKeypair,
    author_hash: [u8; 32],
) -> SignedManifest {
    let payload = ManifestPayload {
        repo_name: repo_name.into(),
        refs: BTreeMap::from([(
            "refs/heads/main".into(),
            format!("commit-{seq}-{repo_name}"),
        )]),
        pack_manifest: Vec::new(),
    };
    create_signed_manifest(
        repo_id,
        key,
        seq,
        prev_state_hash,
        &payload,
        signer,
        author_hash,
    )
    .expect("create signed manifest")
}

fn make_social_event(
    repo_id: Uuid,
    key: &SocialEpochKey,
    seq: u64,
    prev_event_hash: Option<[u8; 32]>,
    message: &str,
    signer: &HybridSigningKeypair,
    author_hash: [u8; 32],
) -> SignedSocialEvent {
    let payload = SocialEventPayload {
        author_display_hint: "alice".into(),
        created_at_unix: 1_766_580_000 + seq as i64,
        kind: SocialEventKind::ChatNote {
            message: message.into(),
            mentions: Vec::new(),
        },
    };
    create_signed_event(
        repo_id,
        key,
        seq,
        prev_event_hash,
        &payload,
        signer,
        author_hash,
    )
    .expect("create signed social event")
}

#[test]
fn local_state_pin_rejects_rollback_and_same_seq_equivocation() {
    let repo_id = Uuid::new_v4();
    let key = VcsEpochKey::generate(0);
    let signer = HybridSigningKeypair::generate();
    let author_hash = [0x11; 32];

    let m1 = make_manifest(repo_id, &key, 1, None, "alpha", &signer, author_hash);
    let h1 = m1.state_hash();

    let m2 = make_manifest(repo_id, &key, 2, Some(h1), "alpha", &signer, author_hash);
    let h2 = m2.state_hash();

    let m2_evil = make_manifest(
        repo_id,
        &key,
        2,
        Some(h1),
        "alpha-fork",
        &signer,
        author_hash,
    );
    let h2_evil = m2_evil.state_hash();
    assert_ne!(h2, h2_evil);

    let m3 = make_manifest(repo_id, &key, 3, Some(h2), "alpha", &signer, author_hash);
    let h3 = m3.state_hash();

    let mut pin = LocalStatePin::new(repo_id);
    assert_eq!(pin.manifest_epoch, 0);
    assert_eq!(pin.manifest_seq, 0);
    assert_eq!(pin.manifest_hash, [0u8; 32]);
    assert_eq!(pin.social_seq, 0);
    assert_eq!(pin.social_hash, None);

    pin.verify_and_advance_manifest(&m1).expect("advance to 1");
    assert_eq!(pin.manifest_seq, 1);
    assert_eq!(pin.manifest_hash, h1);

    pin.verify_and_advance_manifest(&m2).expect("advance to 2");
    assert_eq!(pin.manifest_seq, 2);
    assert_eq!(pin.manifest_hash, h2);

    // Exact replay at current seq is idempotent.
    pin.verify_and_advance_manifest(&m2)
        .expect("idempotent replay at seq 2");

    // Rollback to seq 1 must fail without mutating pin.
    let err = pin.verify_and_advance_manifest(&m1).unwrap_err();
    assert_eq!(
        err,
        SyncError::RollbackDetected {
            pinned_seq: 2,
            received_seq: 1,
        }
    );
    assert_eq!(pin.manifest_seq, 2);
    assert_eq!(pin.manifest_hash, h2);

    // Same-seq equivocation must fail without mutating pin.
    let err = pin.verify_and_advance_manifest(&m2_evil).unwrap_err();
    assert_eq!(
        err,
        SyncError::EquivocationDetected {
            seq: 2,
            pinned_hash: h2,
            received_hash: h2_evil,
        }
    );
    assert_eq!(pin.manifest_seq, 2);
    assert_eq!(pin.manifest_hash, h2);

    // Valid sequential advance to seq 3 succeeds.
    pin.verify_and_advance_manifest(&m3).expect("advance to 3");
    assert_eq!(pin.manifest_seq, 3);
    assert_eq!(pin.manifest_hash, h3);
}

#[test]
fn local_state_pin_rejects_epoch_rollback_broken_prev_hash_and_wrong_repo() {
    let repo_id = Uuid::new_v4();
    let other_repo = Uuid::new_v4();
    let key0 = VcsEpochKey::generate(0);
    let key1 = VcsEpochKey::generate(1);
    let key2 = VcsEpochKey::generate(2);
    let signer = HybridSigningKeypair::generate();
    let author_hash = [0x22; 32];

    let mut pin = LocalStatePin::new(repo_id);

    // Genesis seq 0 with non-None prev_state_hash is rejected on fresh pin.
    let bad_genesis = make_manifest(
        repo_id,
        &key0,
        0,
        Some([0x99; 32]),
        "repo",
        &signer,
        author_hash,
    );
    assert!(matches!(
        pin.verify_and_advance_manifest(&bad_genesis),
        Err(SyncError::Protocol(_))
    ));
    assert_eq!(pin.manifest_hash, [0u8; 32]);

    // Valid genesis seq 0 at epoch 0.
    let m0 = make_manifest(repo_id, &key0, 0, None, "repo", &signer, author_hash);
    let h0 = m0.state_hash();
    pin.verify_and_advance_manifest(&m0)
        .expect("accept genesis seq 0");

    // Wrong repo id must be rejected.
    let wrong_repo = make_manifest(other_repo, &key0, 1, Some(h0), "repo", &signer, author_hash);
    assert!(matches!(
        pin.verify_and_advance_manifest(&wrong_repo),
        Err(SyncError::Protocol(_))
    ));

    // Advance to epoch 1, seq 1.
    let m1 = make_manifest(repo_id, &key1, 1, Some(h0), "repo", &signer, author_hash);
    let h1 = m1.state_hash();
    pin.verify_and_advance_manifest(&m1)
        .expect("advance to epoch 1 seq 1");
    assert_eq!(pin.manifest_epoch, 1);

    // Epoch rollback (higher seq claiming older epoch 0) must be rejected.
    let epoch_rollback = make_manifest(repo_id, &key0, 2, Some(h1), "repo", &signer, author_hash);
    assert_eq!(
        pin.verify_and_advance_manifest(&epoch_rollback)
            .unwrap_err(),
        SyncError::RollbackDetected {
            pinned_seq: 1,
            received_seq: 2,
        }
    );
    assert_eq!(pin.manifest_epoch, 1);
    assert_eq!(pin.manifest_seq, 1);
    assert_eq!(pin.manifest_hash, h1);

    // Broken prev_state_hash at seq + 1 must be rejected.
    let broken_prev = make_manifest(
        repo_id,
        &key1,
        2,
        Some([0xAA; 32]),
        "repo",
        &signer,
        author_hash,
    );
    assert!(matches!(
        pin.verify_and_advance_manifest(&broken_prev),
        Err(SyncError::Protocol(_))
    ));
    let missing_prev = make_manifest(repo_id, &key1, 2, None, "repo", &signer, author_hash);
    assert!(matches!(
        pin.verify_and_advance_manifest(&missing_prev),
        Err(SyncError::Protocol(_))
    ));
    assert_eq!(pin.manifest_seq, 1);

    // Skip-ahead with missing prev_state_hash is rejected; with Some(_) advances epoch & seq.
    let bad_jump = make_manifest(repo_id, &key2, 4, None, "repo", &signer, author_hash);
    assert!(matches!(
        pin.verify_and_advance_manifest(&bad_jump),
        Err(SyncError::Protocol(_))
    ));
    let good_jump = make_manifest(
        repo_id,
        &key2,
        4,
        Some([0xBB; 32]),
        "repo",
        &signer,
        author_hash,
    );
    let h4 = good_jump.state_hash();
    pin.verify_and_advance_manifest(&good_jump)
        .expect("accept skip-ahead with non-empty prev hash");
    assert_eq!(pin.manifest_epoch, 2);
    assert_eq!(pin.manifest_seq, 4);
    assert_eq!(pin.manifest_hash, h4);

    // LocalStatePin persists cleanly via serde JSON.
    let json = serde_json::to_string(&pin).expect("serialize pin");
    let decoded: LocalStatePin = serde_json::from_str(&json).expect("deserialize pin");
    assert_eq!(decoded, pin);
}

#[test]
fn local_state_pin_enforces_social_rollback_equivocation_and_chain_continuity() {
    let repo_id = Uuid::new_v4();
    let other_repo = Uuid::new_v4();
    let s_key = SocialEpochKey::generate(0);
    let v_key = VcsEpochKey::generate(0);
    let signer = HybridSigningKeypair::generate();
    let author_hash = [0x33; 32];

    let mut pin = LocalStatePin::new(repo_id);

    // Genesis social seq 0 with Some prev is rejected.
    let bad_s0 = make_social_event(
        repo_id,
        &s_key,
        0,
        Some([0x99; 32]),
        "bad-genesis",
        &signer,
        author_hash,
    );
    assert!(matches!(
        pin.verify_and_advance_social(&bad_s0),
        Err(SyncError::Protocol(_))
    ));

    let e1 = make_social_event(repo_id, &s_key, 1, None, "knk ping 1", &signer, author_hash);
    let h1 = e1.event_hash();
    let e2 = make_social_event(
        repo_id,
        &s_key,
        2,
        Some(h1),
        "knk ping 2",
        &signer,
        author_hash,
    );
    let h2 = e2.event_hash();
    let e2_evil = make_social_event(
        repo_id,
        &s_key,
        2,
        Some(h1),
        "knk forged 2",
        &signer,
        author_hash,
    );
    let h2_evil = e2_evil.event_hash();
    let e3 = make_social_event(
        repo_id,
        &s_key,
        3,
        Some(h2),
        "knk ping 3",
        &signer,
        author_hash,
    );
    let h3 = e3.event_hash();

    pin.verify_and_advance_social(&e1).expect("social seq 1");
    pin.verify_and_advance_social(&e2).expect("social seq 2");
    pin.verify_and_advance_social(&e2)
        .expect("social seq 2 idempotent replay");

    // Wrong repo rejected.
    let wrong_repo = make_social_event(
        other_repo,
        &s_key,
        3,
        Some(h2),
        "wrong repo",
        &signer,
        author_hash,
    );
    assert!(matches!(
        pin.verify_and_advance_social(&wrong_repo),
        Err(SyncError::Protocol(_))
    ));

    // Rollback rejected.
    assert_eq!(
        pin.verify_and_advance_social(&e1).unwrap_err(),
        SyncError::RollbackDetected {
            pinned_seq: 2,
            received_seq: 1,
        }
    );

    // Same-seq equivocation rejected.
    assert_eq!(
        pin.verify_and_advance_social(&e2_evil).unwrap_err(),
        SyncError::EquivocationDetected {
            seq: 2,
            pinned_hash: h2,
            received_hash: h2_evil,
        }
    );

    // Broken prev_event_hash at seq + 1 rejected.
    let broken_e3 = make_social_event(
        repo_id,
        &s_key,
        3,
        Some([0xCC; 32]),
        "broken",
        &signer,
        author_hash,
    );
    assert!(matches!(
        pin.verify_and_advance_social(&broken_e3),
        Err(SyncError::Protocol(_))
    ));
    let missing_prev_e3 =
        make_social_event(repo_id, &s_key, 3, None, "missing", &signer, author_hash);
    assert!(matches!(
        pin.verify_and_advance_social(&missing_prev_e3),
        Err(SyncError::Protocol(_))
    ));

    // Unlinked skip-ahead (seq gap 2 -> 4) must be rejected without mutating pin.
    let gap_e4 = make_social_event(
        repo_id,
        &s_key,
        4,
        Some([0xDD; 32]),
        "gap",
        &signer,
        author_hash,
    );
    assert!(matches!(
        pin.verify_and_advance_social(&gap_e4),
        Err(SyncError::Protocol(_))
    ));
    assert_eq!(pin.social_seq, 2);
    assert_eq!(pin.social_hash, Some(h2));

    // Valid sequential advance succeeds without disturbing manifest pin.
    pin.verify_and_advance_social(&e3).expect("social seq 3");
    assert_eq!(pin.social_seq, 3);
    assert_eq!(pin.social_hash, Some(h3));
    assert_eq!(pin.manifest_seq, 0);
    assert_eq!(pin.manifest_hash, [0u8; 32]);

    // Manifest pin advances independently of social pin.
    let m0 = make_manifest(repo_id, &v_key, 0, None, "repo", &signer, author_hash);
    pin.verify_and_advance_manifest(&m0)
        .expect("manifest seq 0");
    assert_eq!(pin.social_seq, 3);
    assert_eq!(pin.social_hash, Some(h3));

    // Social genesis seq 0 equivocation is caught when pinned at seq 0.
    let mut genesis_pin = LocalStatePin::new(repo_id);
    let s0 = make_social_event(repo_id, &s_key, 0, None, "g0", &signer, author_hash);
    let s0_evil = make_social_event(repo_id, &s_key, 0, None, "g0-evil", &signer, author_hash);
    genesis_pin
        .verify_and_advance_social(&s0)
        .expect("social genesis 0");
    assert_eq!(
        genesis_pin.verify_and_advance_social(&s0_evil).unwrap_err(),
        SyncError::EquivocationDetected {
            seq: 0,
            pinned_hash: s0.event_hash(),
            received_hash: s0_evil.event_hash(),
        }
    );
}

#[test]
fn auth_challenge_message_is_deterministic_and_binds_all_fields() {
    assert_eq!(AUTH_CHALLENGE_SIG_DOMAIN, "netground-v1-auth-challenge");

    let challenge_id = Uuid::new_v4();
    let nonce = [0x42u8; 32];
    let pubkey_hash = [0x7Au8; 32];

    let msg_a = auth_challenge_message(challenge_id, &nonce, &pubkey_hash);
    let msg_b = auth_challenge_message(challenge_id, &nonce, &pubkey_hash);
    assert_eq!(msg_a, msg_b);
    assert_eq!(msg_a.len(), 16 + 32 + 32);
    assert_eq!(&msg_a[0..16], challenge_id.as_bytes());
    assert_eq!(&msg_a[16..48], &nonce);
    assert_eq!(&msg_a[48..80], &pubkey_hash);

    let other_id = Uuid::new_v4();
    assert_ne!(
        msg_a,
        auth_challenge_message(other_id, &nonce, &pubkey_hash)
    );

    let mut other_nonce = nonce;
    other_nonce[0] ^= 0x01;
    assert_ne!(
        msg_a,
        auth_challenge_message(challenge_id, &other_nonce, &pubkey_hash)
    );

    let mut other_hash = pubkey_hash;
    other_hash[31] ^= 0x01;
    assert_ne!(
        msg_a,
        auth_challenge_message(challenge_id, &nonce, &other_hash)
    );
}
