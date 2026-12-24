use std::collections::HashMap;

use ng_crypto::{CryptoError, HybridSigningKeypair, SocialEpochKey};
use ng_social::{
    create_signed_event, verify_and_decrypt_event, ReviewStatus, SignedSocialEvent, SocialError,
    SocialEventKind, SocialEventPayload,
};
use uuid::Uuid;

fn test_pubkey_hash(tag: u8) -> [u8; 32] {
    [tag; 32]
}

#[test]
fn social_event_chain_encrypts_verifies_and_skips_pre_join_epochs_cleanly() {
    let repo_id = Uuid::new_v4();
    let epoch0_key = SocialEpochKey::generate(0);
    let epoch1_key = SocialEpochKey::generate(1);

    let alice = HybridSigningKeypair::generate();
    let bob = HybridSigningKeypair::generate();
    let alice_hash = test_pubkey_hash(0xA1);
    let bob_hash = test_pubkey_hash(0xB2);

    // 1. CommitPing in epoch 0, seq 1
    let ping_payload = SocialEventPayload {
        author_display_hint: "alice".into(),
        created_at_unix: 1_766_579_200,
        kind: SocialEventKind::CommitPing {
            message: "knk auth tarafını güncelledim, pull al".into(),
            commit_oid: "0123456789abcdef0123456789abcdef01234567".into(),
            changed_files_count: 4,
            mentions: vec!["bob".into()],
        },
    };
    let e1 = create_signed_event(
        repo_id,
        &epoch0_key,
        1,
        None,
        &ping_payload,
        &alice,
        alice_hash,
    )
    .expect("create CommitPing");

    // 2. ChatNote in epoch 0, seq 2 chained off e1
    let note_payload = SocialEventPayload {
        author_display_hint: "bob".into(),
        created_at_unix: 1_766_579_260,
        kind: SocialEventKind::ChatNote {
            message: "tamam bakıyorum şimdi".into(),
            mentions: vec!["alice".into()],
        },
    };
    let e2 = create_signed_event(
        repo_id,
        &epoch0_key,
        2,
        Some(e1.event_hash()),
        &note_payload,
        &bob,
        bob_hash,
    )
    .expect("create ChatNote");

    // 3. ReviewComment (Lgtm) in epoch 1, seq 3 chained off e2
    let review_payload = SocialEventPayload {
        author_display_hint: "bob".into(),
        created_at_unix: 1_766_579_320,
        kind: SocialEventKind::ReviewComment {
            commit_oid: "0123456789abcdef0123456789abcdef01234567".into(),
            file_path: "src/auth/jwt.rs".into(),
            start_line: 42,
            end_line: 58,
            body: "token rotation looks solid".into(),
            status: ReviewStatus::Lgtm,
        },
    };
    let e3 = create_signed_event(
        repo_id,
        &epoch1_key,
        3,
        Some(e2.event_hash()),
        &review_payload,
        &bob,
        bob_hash,
    )
    .expect("create ReviewComment");

    // 4. Ciphertexts must not contain any plaintext strings
    for (ct, forbidden) in [
        (
            &e1.encrypted_payload.ciphertext,
            &["knk auth", "güncelledim", "pull al", "alice"][..],
        ),
        (
            &e2.encrypted_payload.ciphertext,
            &["tamam", "bakıyorum", "bob"][..],
        ),
        (
            &e3.encrypted_payload.ciphertext,
            &["src/auth/jwt.rs", "token rotation", "bob"][..],
        ),
    ] {
        for needle in forbidden {
            assert!(
                !ct.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "ciphertext leaked plaintext substring: {needle}"
            );
        }
    }

    // 5. Full member holding epochs {0, 1} decrypts all events in order
    let full_keys = HashMap::from([
        (
            0,
            SocialEpochKey::from_secret(0, *epoch0_key.secret_bytes()),
        ),
        (
            1,
            SocialEpochKey::from_secret(1, *epoch1_key.secret_bytes()),
        ),
    ]);
    let d1 = verify_and_decrypt_event(&e1, &full_keys, alice.verifying_key(), None)
        .expect("verify e1")
        .expect("decrypt e1");
    assert_eq!(d1, ping_payload);

    let d2 = verify_and_decrypt_event(&e2, &full_keys, bob.verifying_key(), Some(e1.event_hash()))
        .expect("verify e2")
        .expect("decrypt e2");
    assert_eq!(d2, note_payload);

    let d3 = verify_and_decrypt_event(&e3, &full_keys, bob.verifying_key(), Some(e2.event_hash()))
        .expect("verify e3")
        .expect("decrypt e3");
    assert_eq!(d3, review_payload);

    // 6. FromJoin member with only epoch {1} gets Ok(None) for epoch 0 events and Ok(Some(_)) for epoch 1
    let from_join_keys = HashMap::from([(1, epoch1_key)]);
    let fj1 = verify_and_decrypt_event(&e1, &from_join_keys, alice.verifying_key(), None)
        .expect("verify pre-join e1");
    assert_eq!(fj1, None);

    let fj2 = verify_and_decrypt_event(
        &e2,
        &from_join_keys,
        bob.verifying_key(),
        Some(e1.event_hash()),
    )
    .expect("verify pre-join e2");
    assert_eq!(fj2, None);

    let fj3 = verify_and_decrypt_event(
        &e3,
        &from_join_keys,
        bob.verifying_key(),
        Some(e2.event_hash()),
    )
    .expect("verify post-join e3");
    assert_eq!(fj3, Some(review_payload));

    // 7. Tampering prev_event_hash returns Err(SocialError::BrokenChain)
    let mut broken = e2.clone();
    broken.prev_event_hash = Some([0x99; 32]);
    let err = verify_and_decrypt_event(
        &broken,
        &full_keys,
        bob.verifying_key(),
        Some(e1.event_hash()),
    )
    .unwrap_err();
    assert!(matches!(err, SocialError::BrokenChain));

    // Passing wrong expected_prev_hash also returns Err(SocialError::BrokenChain)
    let err_missing_prev =
        verify_and_decrypt_event(&e2, &full_keys, bob.verifying_key(), None).unwrap_err();
    assert!(matches!(err_missing_prev, SocialError::BrokenChain));
}

#[test]
fn tampered_signature_and_verify_before_decrypt_are_enforced() {
    let repo_id = Uuid::new_v4();
    let key = SocialEpochKey::generate(0);
    let signer = HybridSigningKeypair::generate();
    let keys = HashMap::from([(0, key)]);
    let key_ref = keys.get(&0).unwrap();

    let payload = SocialEventPayload {
        author_display_hint: "carol".into(),
        created_at_unix: 1_766_580_000,
        kind: SocialEventKind::ReviewComment {
            commit_oid: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            file_path: "src/lib.rs".into(),
            start_line: 1,
            end_line: 10,
            body: "needs error context".into(),
            status: ReviewStatus::ChangesRequested,
        },
    };
    let event = create_signed_event(
        repo_id,
        key_ref,
        1,
        None,
        &payload,
        &signer,
        test_pubkey_hash(0xC3),
    )
    .unwrap();

    // Tamper Ed25519 signature byte
    let mut bad_ed = event.clone();
    bad_ed.signature.ed25519_sig[0] ^= 0xff;
    let err = verify_and_decrypt_event(&bad_ed, &keys, signer.verifying_key(), None).unwrap_err();
    assert!(matches!(
        err,
        SocialError::Crypto(CryptoError::InvalidSignature)
    ));

    // Tamper ML-DSA-65 signature byte
    let mut bad_mldsa = event.clone();
    bad_mldsa.signature.mldsa_sig[0] ^= 0xff;
    let err =
        verify_and_decrypt_event(&bad_mldsa, &keys, signer.verifying_key(), None).unwrap_err();
    assert!(matches!(
        err,
        SocialError::Crypto(CryptoError::InvalidSignature)
    ));

    // Tamper ciphertext without re-signing: signature verification MUST fail BEFORE AEAD decrypt
    let mut bad_ct = event.clone();
    bad_ct.encrypted_payload.ciphertext[0] ^= 0x01;
    let err = verify_and_decrypt_event(&bad_ct, &keys, signer.verifying_key(), None).unwrap_err();
    assert!(matches!(
        err,
        SocialError::Crypto(CryptoError::InvalidSignature)
    ));

    // Also verify CommentOnly status round-trips cleanly
    let comment_only = SocialEventPayload {
        author_display_hint: "carol".into(),
        created_at_unix: 1_766_580_010,
        kind: SocialEventKind::ReviewComment {
            commit_oid: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".into(),
            file_path: "src/lib.rs".into(),
            start_line: 12,
            end_line: 12,
            body: "nit".into(),
            status: ReviewStatus::CommentOnly,
        },
    };
    let e_comment = create_signed_event(
        repo_id,
        key_ref,
        2,
        Some(event.event_hash()),
        &comment_only,
        &signer,
        test_pubkey_hash(0xC3),
    )
    .unwrap();
    let decrypted = verify_and_decrypt_event(
        &e_comment,
        &keys,
        signer.verifying_key(),
        Some(event.event_hash()),
    )
    .unwrap();
    assert_eq!(decrypted, Some(comment_only));
}

#[test]
fn cross_repo_and_cross_epoch_aad_mismatch_is_rejected() {
    let repo_a = Uuid::new_v4();
    let repo_b = Uuid::new_v4();
    let key0 = SocialEpochKey::generate(0);
    let key1 = SocialEpochKey::generate(1);
    let signer = HybridSigningKeypair::generate();
    let author_hash = test_pubkey_hash(0xD4);

    let payload = SocialEventPayload {
        author_display_hint: "dave".into(),
        created_at_unix: 1_766_580_100,
        kind: SocialEventKind::ChatNote {
            message: "secret note".into(),
            mentions: vec![],
        },
    };
    let event_a0 =
        create_signed_event(repo_a, &key0, 1, None, &payload, &signer, author_hash).unwrap();

    let keys = HashMap::from([(0, key0), (1, key1)]);

    // 1. Cross-repo replay: move encrypted_payload from repo_a to repo_b
    let cross_repo = SignedSocialEvent {
        repo_id: repo_b,
        epoch: event_a0.epoch,
        seq: event_a0.seq,
        prev_event_hash: event_a0.prev_event_hash,
        encrypted_payload: event_a0.encrypted_payload.clone(),
        author_pubkey_hash: author_hash,
        signature: event_a0.signature.clone(),
    };
    let err =
        verify_and_decrypt_event(&cross_repo, &keys, signer.verifying_key(), None).unwrap_err();
    assert!(matches!(
        err,
        SocialError::Crypto(CryptoError::AuthenticationFailed)
    ));

    // 2. Cross-epoch replay: move encrypted_payload from epoch 0 to epoch 1
    let cross_epoch = SignedSocialEvent {
        repo_id: repo_a,
        epoch: 1,
        seq: event_a0.seq,
        prev_event_hash: event_a0.prev_event_hash,
        encrypted_payload: event_a0.encrypted_payload.clone(),
        author_pubkey_hash: author_hash,
        signature: event_a0.signature.clone(),
    };
    let err =
        verify_and_decrypt_event(&cross_epoch, &keys, signer.verifying_key(), None).unwrap_err();
    assert!(matches!(
        err,
        SocialError::Crypto(CryptoError::AuthenticationFailed)
    ));

    // 3. Even a FromJoin member without epoch 0 key rejects AAD-mismatched envelope
    let empty_keys = HashMap::new();
    let mut mismatched_aad = event_a0.clone();
    mismatched_aad.encrypted_payload.aad.repo_id = repo_b;
    let err = verify_and_decrypt_event(&mismatched_aad, &empty_keys, signer.verifying_key(), None)
        .unwrap_err();
    assert!(matches!(
        err,
        SocialError::Crypto(CryptoError::AuthenticationFailed)
    ));

    // 4. Key inserted under mismatched epoch in local map returns EventEpochMismatch
    let mismatched_map = HashMap::from([(0, SocialEpochKey::generate(99))]);
    let err = verify_and_decrypt_event(&event_a0, &mismatched_map, signer.verifying_key(), None)
        .unwrap_err();
    assert!(matches!(
        err,
        SocialError::EventEpochMismatch {
            expected: 0,
            actual: 99
        }
    ));
}
