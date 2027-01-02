use ng_crypto::{
    create_initial_epoch, open_envelope, rotate_epoch, seal_envelope, unwrap_epoch_keys_for_member,
    unwrap_secret, verify_epoch_bundle, wrap_secret_for_recipient, AadContext, CodeHistoryPolicy,
    CryptoError, DeviceIdentity, EncryptedEnvelope, EpochBundle, HybridKemKeypair,
    HybridKemPublicKey, MemberEntry, ObjectType, RepoPolicy, Role, SocialEpochKey,
    SocialHistoryPolicy, UserRootIdentity, VcsEpochKey, WrappedKeySlot, PROTOCOL_VERSION,
};
use uuid::Uuid;
use zeroize::Zeroize;

#[test]
fn cross_context_aad_replay_fails_authentication() {
    let repo_a = Uuid::new_v4();
    let repo_b = Uuid::new_v4();
    let vcs_key = VcsEpochKey::generate(0);
    let aad_a = AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id: repo_a,
        epoch: 0,
        object_type: ObjectType::BlobChunk,
    };
    let plaintext = b"secret source code";
    let env = seal_envelope(&vcs_key.blob_enc_key(), aad_a, plaintext).unwrap();
    assert_eq!(
        open_envelope(&vcs_key.blob_enc_key(), &aad_a, &env).unwrap(),
        plaintext
    );

    // Random 24-byte nonces must differ across seals of identical inputs.
    let env_second = seal_envelope(&vcs_key.blob_enc_key(), aad_a, plaintext).unwrap();
    assert_ne!(env.nonce, env_second.nonce);

    // Same repo, wrong epoch
    let wrong_epoch = AadContext { epoch: 1, ..aad_a };
    assert!(matches!(
        open_envelope(&vcs_key.blob_enc_key(), &wrong_epoch, &env),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Different repo
    let wrong_repo = AadContext {
        repo_id: repo_b,
        ..aad_a
    };
    assert!(matches!(
        open_envelope(&vcs_key.blob_enc_key(), &wrong_repo, &env),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Wrong object type
    let wrong_type = AadContext {
        object_type: ObjectType::RepoManifest,
        ..aad_a
    };
    assert!(matches!(
        open_envelope(&vcs_key.blob_enc_key(), &wrong_type, &env),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Wrong protocol version
    let wrong_version = AadContext {
        protocol_version: PROTOCOL_VERSION + 1,
        ..aad_a
    };
    assert!(matches!(
        open_envelope(&vcs_key.blob_enc_key(), &wrong_version, &env),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Tampered env.aad rewritten to match expected_aad (must still fail AEAD tag check)
    let mut forged_env = env.clone();
    forged_env.aad = wrong_epoch;
    assert!(matches!(
        open_envelope(&vcs_key.blob_enc_key(), &wrong_epoch, &forged_env),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Tampered ciphertext and nonce
    let mut bad_ct = env.clone();
    bad_ct.ciphertext[0] ^= 0x01;
    assert!(matches!(
        open_envelope(&vcs_key.blob_enc_key(), &aad_a, &bad_ct),
        Err(CryptoError::AuthenticationFailed)
    ));

    let mut bad_nonce = env.clone();
    bad_nonce.nonce[0] ^= 0x80;
    assert!(matches!(
        open_envelope(&vcs_key.blob_enc_key(), &aad_a, &bad_nonce),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Wrong key (e.g., manifest key instead of blob key)
    assert!(matches!(
        open_envelope(&vcs_key.manifest_enc_key(), &aad_a, &env),
        Err(CryptoError::AuthenticationFailed)
    ));
}

#[test]
fn key_commitment_rejects_tampered_commitment_and_binds_key_context() {
    let repo_id = Uuid::new_v4();
    let k1 = VcsEpochKey::generate(0);
    let k2 = VcsEpochKey::generate(0);
    let aad = AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id,
        epoch: 0,
        object_type: ObjectType::BlobChunk,
    };

    let env1 = seal_envelope(&k1.blob_enc_key(), aad, b"cmt4 key-committing payload").unwrap();
    let env2 = seal_envelope(&k2.blob_enc_key(), aad, b"cmt4 key-committing payload").unwrap();

    // Non-trivial 32-byte key commitment is populated and differs across keys
    assert_ne!(env1.key_commitment, [0u8; 32]);
    assert_ne!(env1.key_commitment, env2.key_commitment);

    // Tampering with key_commitment alone (ciphertext & Poly1305 tag untouched) MUST fail
    let mut bad_commit = env1.clone();
    bad_commit.key_commitment[0] ^= 0x01;
    assert!(matches!(
        open_envelope(&k1.blob_enc_key(), &aad, &bad_commit),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Copying env2's commitment onto env1 MUST fail under both keys
    let mut swapped_commit = env1.clone();
    swapped_commit.key_commitment = env2.key_commitment;
    assert!(matches!(
        open_envelope(&k1.blob_enc_key(), &aad, &swapped_commit),
        Err(CryptoError::AuthenticationFailed)
    ));
    assert!(matches!(
        open_envelope(&k2.blob_enc_key(), &aad, &swapped_commit),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Truncated ciphertext (< 16-byte Poly1305 tag) fails cleanly without panicking
    let mut short_ct = env1.clone();
    short_ct.ciphertext.truncate(15);
    assert!(matches!(
        open_envelope(&k1.blob_enc_key(), &aad, &short_ct),
        Err(CryptoError::AuthenticationFailed)
    ));
}

#[test]
fn keyed_dedup_differs_across_repos_and_matches_within_same_epoch() {
    let k1 = VcsEpochKey::generate(0);
    let k2 = VcsEpochKey::generate(0);
    assert_eq!(
        k1.compute_blob_id(b"fn main() {}"),
        k1.compute_blob_id(b"fn main() {}")
    );
    assert_ne!(
        k1.compute_blob_id(b"fn main() {}"),
        k1.compute_blob_id(b"fn main() { }\n")
    );
    assert_ne!(
        k1.compute_blob_id(b"fn main() {}"),
        k2.compute_blob_id(b"fn main() {}")
    );
}

#[test]
fn aad_context_canonical_encoding_matches_spec() {
    let repo_id = Uuid::from_bytes([
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10,
    ]);
    let aad = AadContext {
        protocol_version: 0x0102,
        repo_id,
        epoch: 0x0102_0304_0506_0708,
        object_type: ObjectType::KeyBag,
    };
    let bytes = aad.to_bytes();
    assert_eq!(&bytes[0..2], &[0x01, 0x02]);
    assert_eq!(&bytes[2..18], repo_id.as_bytes());
    assert_eq!(
        &bytes[18..26],
        &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
    );
    assert_eq!(bytes[26], 4);

    assert_eq!(ObjectType::BlobChunk as u8, 1);
    assert_eq!(ObjectType::RepoManifest as u8, 2);
    assert_eq!(ObjectType::SocialEvent as u8, 3);
    assert_eq!(ObjectType::KeyBag as u8, 4);
    assert_eq!(ObjectType::ColdBackup as u8, 5);
    assert_eq!(ObjectType::AuditLog as u8, 6);
}

#[test]
fn separated_epoch_keys_derive_distinct_subkeys_redact_debug_and_zeroize() {
    let shared_secret = [0xA5u8; 32];
    let mut vcs = VcsEpochKey::from_secret(7, shared_secret);
    let mut social = SocialEpochKey::from_secret(7, shared_secret);

    assert_eq!(vcs.epoch, 7);
    assert_eq!(social.epoch, 7);
    assert_eq!(vcs.secret_bytes(), &shared_secret);
    assert_eq!(social.secret_bytes(), &shared_secret);

    let subkeys = [
        vcs.blob_enc_key(),
        vcs.manifest_enc_key(),
        vcs.dedup_mac_key(),
        social.social_enc_key(),
    ];
    for i in 0..subkeys.len() {
        for j in (i + 1)..subkeys.len() {
            assert_ne!(subkeys[i], subkeys[j]);
        }
    }

    let vcs_dbg = format!("{vcs:?}");
    let social_dbg = format!("{social:?}");
    assert!(vcs_dbg.contains('7'));
    assert!(social_dbg.contains('7'));
    assert!(!vcs_dbg.contains("165"));
    assert!(!vcs_dbg.contains("a5"));
    assert!(!social_dbg.contains("165"));
    assert!(!social_dbg.contains("a5"));

    // Postcard round-trip preserves epoch and secret.
    let vcs_clone = vcs.clone();
    let vcs_rt: VcsEpochKey =
        postcard::from_bytes(&postcard::to_stdvec(&vcs_clone).unwrap()).unwrap();
    assert_eq!(vcs_rt.epoch, vcs.epoch);
    assert_eq!(vcs_rt.secret_bytes(), vcs.secret_bytes());

    let social_clone = social.clone();
    let social_rt: SocialEpochKey =
        postcard::from_bytes(&postcard::to_stdvec(&social_clone).unwrap()).unwrap();
    assert_eq!(social_rt.epoch, social.epoch);
    assert_eq!(social_rt.secret_bytes(), social.secret_bytes());

    vcs.zeroize();
    social.zeroize();
    assert_eq!(vcs.secret_bytes(), &[0u8; 32]);
    assert_eq!(social.secret_bytes(), &[0u8; 32]);

    assert_eq!(
        SocialHistoryPolicy::default(),
        SocialHistoryPolicy::FromJoin
    );
    assert_eq!(CodeHistoryPolicy::default(), CodeHistoryPolicy::Full);
    assert_eq!(
        postcard::from_bytes::<SocialHistoryPolicy>(
            &postcard::to_stdvec(&SocialHistoryPolicy::Full).unwrap()
        )
        .unwrap(),
        SocialHistoryPolicy::Full
    );
    assert_eq!(
        postcard::from_bytes::<CodeHistoryPolicy>(
            &postcard::to_stdvec(&CodeHistoryPolicy::FreshBaseline).unwrap()
        )
        .unwrap(),
        CodeHistoryPolicy::FreshBaseline
    );
}

#[test]
fn wrapped_key_slot_roundtrip_and_context_binding() {
    let repo_a = Uuid::new_v4();
    let repo_b = Uuid::new_v4();
    let alice = HybridKemKeypair::generate();
    let bob = HybridKemKeypair::generate();
    let vcs = VcsEpochKey::generate(3);

    let alice_hash = alice.public_key().key_hash();
    let bob_hash = bob.public_key().key_hash();
    assert_ne!(alice_hash, bob_hash);

    let mut flipped_x = alice.public_key().clone();
    flipped_x.x25519_pk[0] ^= 0x01;
    assert_ne!(alice_hash, flipped_x.key_hash());

    let mut flipped_mlkem = alice.public_key().clone();
    flipped_mlkem.mlkem_ek[0] ^= 0x01;
    assert_ne!(alice_hash, flipped_mlkem.key_hash());

    // Ensure key_hash is deterministic.
    let alice_pk_copy: HybridKemPublicKey = alice.public_key().clone();
    assert_eq!(alice_hash, alice_pk_copy.key_hash());

    let slot =
        wrap_secret_for_recipient(repo_a, 3, alice.public_key(), vcs.secret_bytes()).unwrap();
    assert_eq!(slot.recipient_key_hash, alice_hash);
    assert_eq!(
        slot.wrapped_key.aad,
        AadContext {
            protocol_version: PROTOCOL_VERSION,
            repo_id: repo_a,
            epoch: 3,
            object_type: ObjectType::KeyBag,
        }
    );

    let recovered = unwrap_secret(repo_a, 3, &alice, &slot).unwrap();
    assert_eq!(&recovered, vcs.secret_bytes());

    // Postcard round-trip on WrappedKeySlot and EncryptedEnvelope.
    let slot_rt: WrappedKeySlot =
        postcard::from_bytes(&postcard::to_stdvec(&slot).unwrap()).unwrap();
    assert_eq!(slot_rt, slot);
    let env_rt: EncryptedEnvelope =
        postcard::from_bytes(&postcard::to_stdvec(&slot.wrapped_key).unwrap()).unwrap();
    assert_eq!(env_rt, slot.wrapped_key);

    // Wrong recipient
    assert!(matches!(
        unwrap_secret(repo_a, 3, &bob, &slot),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Wrong repo
    assert!(matches!(
        unwrap_secret(repo_b, 3, &alice, &slot),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Wrong epoch
    assert!(matches!(
        unwrap_secret(repo_a, 4, &alice, &slot),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Tampered recipient_key_hash (both arbitrary and swapped to bob)
    let mut bad_hash = slot.clone();
    bad_hash.recipient_key_hash[0] ^= 0xFF;
    assert!(matches!(
        unwrap_secret(repo_a, 3, &alice, &bad_hash),
        Err(CryptoError::AuthenticationFailed)
    ));
    let mut swapped_hash = slot.clone();
    swapped_hash.recipient_key_hash = bob_hash;
    assert!(matches!(
        unwrap_secret(repo_a, 3, &bob, &swapped_hash),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Tampered wrapped_key AAD object type
    let mut bad_aad = slot.clone();
    bad_aad.wrapped_key.aad.object_type = ObjectType::BlobChunk;
    assert!(matches!(
        unwrap_secret(repo_a, 3, &alice, &bad_aad),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Tampered KEM ciphertext
    let mut bad_kem = slot.clone();
    bad_kem.kem_ct.mlkem_ct[0] ^= 0xAA;
    assert!(matches!(
        unwrap_secret(repo_a, 3, &alice, &bad_kem),
        Err(CryptoError::AuthenticationFailed)
    ));

    // Tampered wrapped_key ciphertext
    let mut bad_ct = slot;
    bad_ct.wrapped_key.ciphertext[0] ^= 0x55;
    assert!(matches!(
        unwrap_secret(repo_a, 3, &alice, &bad_ct),
        Err(CryptoError::AuthenticationFailed)
    ));
}

#[test]
fn revoked_member_cannot_unwrap_next_epoch_and_new_member_respects_social_history_policy() {
    let admin = UserRootIdentity::generate();
    let admin_dev = DeviceIdentity::generate();
    let bob = UserRootIdentity::generate();
    let bob_dev = DeviceIdentity::generate();
    let carol = UserRootIdentity::generate();
    let carol_dev = DeviceIdentity::generate();
    let repo_id = Uuid::new_v4();

    // Epoch 0: admin + bob
    let policy = RepoPolicy {
        social_history: SocialHistoryPolicy::FromJoin,
        code_history: CodeHistoryPolicy::Full,
        strict_human_presence: false,
    };
    let (e0, vcs0, soc0) = create_initial_epoch(repo_id, &admin, &admin_dev, policy).unwrap();
    assert!(verify_epoch_bundle(&e0, None).is_ok());

    let members_e1 = vec![
        MemberEntry::from_identities(&admin, &admin_dev, Role::Admin),
        MemberEntry::from_identities(&bob, &bob_dev, Role::Member),
    ];
    let (e1, vcs1, soc1) = rotate_epoch(
        &e0,
        std::slice::from_ref(&vcs0),
        std::slice::from_ref(&soc0),
        members_e1,
        policy,
        &admin.signing,
        admin.pubkey_hash(),
        &[],
    )
    .unwrap();
    assert!(verify_epoch_bundle(&e1, Some(&e0)).is_ok());

    // Epoch 2: revoke bob, invite carol with FromJoin (carol gets full VCS history, NO prior social history)
    let members_e2 = vec![
        MemberEntry::from_identities(&admin, &admin_dev, Role::Admin),
        MemberEntry::from_identities(&carol, &carol_dev, Role::Member),
    ];
    let (e2, vcs2, soc2) = rotate_epoch(
        &e1,
        &[vcs0.clone(), vcs1.clone()],
        &[soc0.clone(), soc1.clone()],
        members_e2,
        policy,
        &admin.signing,
        admin.pubkey_hash(),
        &[admin.pubkey_hash(), bob.pubkey_hash()], // bob is revoked; must NOT receive a slot
    )
    .unwrap();
    assert!(verify_epoch_bundle(&e2, Some(&e1)).is_ok());

    // Bob (revoked) cannot unwrap epoch 2 with either device or recovery KEM
    assert!(unwrap_epoch_keys_for_member(&e2, &bob_dev.kem).is_err());
    assert!(unwrap_epoch_keys_for_member(&e2, &bob.recovery_kem).is_err());
    assert!(e2
        .social_history_key_slots
        .iter()
        .all(
            |s| s.recipient_key_hash != bob_dev.kem.public_key().key_hash()
                && s.recipient_key_hash != bob.recovery_kem.public_key().key_hash()
        ));

    // Carol gets VCS epoch 2 + prior VCS epochs (0, 1), gets Social epoch 2, but 0 prior social epochs
    let (c_vcs, c_soc, c_vcs_hist, c_soc_hist) =
        unwrap_epoch_keys_for_member(&e2, &carol_dev.kem).unwrap();
    assert_eq!(c_vcs.epoch, 2);
    assert_eq!(c_vcs.secret_bytes(), vcs2.secret_bytes());
    assert_eq!(c_soc.epoch, 2);
    assert_eq!(c_soc.secret_bytes(), soc2.secret_bytes());
    assert_eq!(c_vcs_hist.len(), 2);
    assert_eq!(c_vcs_hist[0].secret_bytes(), vcs0.secret_bytes());
    assert_eq!(c_vcs_hist[1].secret_bytes(), vcs1.secret_bytes());
    assert!(c_soc_hist.is_empty());

    // Admin's Recovery Kit KEM can also unwrap epoch 2 + full history
    let (a_vcs, a_soc, a_vcs_hist, a_soc_hist) =
        unwrap_epoch_keys_for_member(&e2, &admin.recovery_kem).unwrap();
    assert_eq!(a_vcs.epoch, 2);
    assert_eq!(a_soc.secret_bytes(), soc2.secret_bytes());
    assert_eq!(a_vcs_hist.len(), 2);
    assert_eq!(a_soc_hist.len(), 2);
    assert_eq!(a_soc_hist[0].secret_bytes(), soc0.secret_bytes());
    assert_eq!(a_soc_hist[1].secret_bytes(), soc1.secret_bytes());

    // Postcard round-trip preserves EpochBundle verification and transition hash
    let e2_bytes = postcard::to_stdvec(&e2).unwrap();
    let e2_rt: EpochBundle = postcard::from_bytes(&e2_bytes).unwrap();
    assert_eq!(e2_rt, e2);
    assert_eq!(e2_rt.transition_hash(), e2.transition_hash());
    assert!(verify_epoch_bundle(&e2_rt, Some(&e1)).is_ok());

    // Member lookup helpers
    assert_eq!(e2.member_role(&admin.pubkey_hash()), Some(Role::Admin));
    assert_eq!(e2.member_role(&carol.pubkey_hash()), Some(Role::Member));
    assert_eq!(e2.member_role(&bob.pubkey_hash()), None);
    assert_eq!(
        e2.find_verifying_key(&admin.pubkey_hash()),
        Some(admin.signing.verifying_key())
    );
    assert_eq!(
        e2.find_verifying_key(&carol.pubkey_hash()),
        Some(carol.signing.verifying_key())
    );
    assert_eq!(e2.find_verifying_key(&bob.pubkey_hash()), None);
}

#[test]
fn full_social_history_and_fresh_baseline_code_history_policies() {
    let admin = UserRootIdentity::generate();
    let admin_dev = DeviceIdentity::generate();
    let carol = UserRootIdentity::generate();
    let carol_dev = DeviceIdentity::generate();
    let repo_id = Uuid::new_v4();

    let init_policy = RepoPolicy {
        social_history: SocialHistoryPolicy::Full,
        code_history: CodeHistoryPolicy::FreshBaseline,
        strict_human_presence: true,
    };
    let (e0, vcs0, soc0) = create_initial_epoch(repo_id, &admin, &admin_dev, init_policy).unwrap();
    assert!(e0.encrypted_vcs_history_bag.is_none());
    assert!(e0.encrypted_social_history_bag.is_none());
    assert!(e0.social_history_key_slots.is_empty());

    // Rotate with Full social history + FreshBaseline code history, signed by admin's device key!
    let members_e1 = vec![
        MemberEntry::from_identities(&admin, &admin_dev, Role::Admin),
        MemberEntry::from_identities(&carol, &carol_dev, Role::ReadOnly),
    ];
    let (e1, _vcs1, _soc1) = rotate_epoch(
        &e0,
        &[vcs0],
        std::slice::from_ref(&soc0),
        members_e1,
        init_policy,
        &admin_dev.signing,
        admin.pubkey_hash(),
        &[], // Full policy grants social history to ALL members even if grant list is empty
    )
    .unwrap();
    assert!(verify_epoch_bundle(&e1, Some(&e0)).is_ok());
    assert!(e1.encrypted_vcs_history_bag.is_none());
    assert!(e1.encrypted_social_history_bag.is_some());
    assert_eq!(e1.member_role(&carol.pubkey_hash()), Some(Role::ReadOnly));

    let (c_vcs, c_soc, c_vcs_hist, c_soc_hist) =
        unwrap_epoch_keys_for_member(&e1, &carol_dev.kem).unwrap();
    assert_eq!(c_vcs.epoch, 1);
    assert_eq!(c_soc.epoch, 1);
    assert!(c_vcs_hist.is_empty());
    assert_eq!(c_soc_hist.len(), 1);
    assert_eq!(c_soc_hist[0].secret_bytes(), soc0.secret_bytes());
}

#[test]
fn epoch_bundle_rejects_non_admin_tampering_and_invalid_transitions() {
    let admin = UserRootIdentity::generate();
    let admin_dev = DeviceIdentity::generate();
    let member = UserRootIdentity::generate();
    let member_dev = DeviceIdentity::generate();
    let reader = UserRootIdentity::generate();
    let reader_dev = DeviceIdentity::generate();
    let outsider = UserRootIdentity::generate();
    let outsider_dev = DeviceIdentity::generate();
    let repo_id = Uuid::new_v4();
    let policy = RepoPolicy {
        social_history: SocialHistoryPolicy::FromJoin,
        code_history: CodeHistoryPolicy::Full,
        strict_human_presence: false,
    };

    let (e0, vcs0, soc0) = create_initial_epoch(repo_id, &admin, &admin_dev, policy).unwrap();

    // epoch 0 verification rejects unexpected prev or prev_transition_hash
    assert!(verify_epoch_bundle(&e0, Some(&e0)).is_err());
    let mut e0_with_prev = e0.clone();
    e0_with_prev.prev_transition_hash = Some([0xAAu8; 32]);
    assert!(verify_epoch_bundle(&e0_with_prev, None).is_err());

    let members_e1 = vec![
        MemberEntry::from_identities(&admin, &admin_dev, Role::Admin),
        MemberEntry::from_identities(&member, &member_dev, Role::Member),
        MemberEntry::from_identities(&reader, &reader_dev, Role::ReadOnly),
    ];
    let (e1, vcs1, soc1) = rotate_epoch(
        &e0,
        std::slice::from_ref(&vcs0),
        std::slice::from_ref(&soc0),
        members_e1.clone(),
        policy,
        &admin.signing,
        admin.pubkey_hash(),
        &[admin.pubkey_hash()],
    )
    .unwrap();

    // Non-admin (Member, ReadOnly, Outsider) cannot rotate epoch
    assert!(rotate_epoch(
        &e1,
        &[vcs0.clone(), vcs1.clone()],
        &[soc0.clone(), soc1.clone()],
        members_e1.clone(),
        policy,
        &member.signing,
        member.pubkey_hash(),
        &[],
    )
    .is_err());
    assert!(rotate_epoch(
        &e1,
        &[vcs0.clone(), vcs1.clone()],
        &[soc0.clone(), soc1.clone()],
        members_e1.clone(),
        policy,
        &reader.signing,
        reader.pubkey_hash(),
        &[],
    )
    .is_err());
    assert!(rotate_epoch(
        &e1,
        &[vcs0.clone(), vcs1.clone()],
        &[soc0.clone(), soc1.clone()],
        members_e1.clone(),
        policy,
        &outsider.signing,
        outsider.pubkey_hash(),
        &[],
    )
    .is_err());

    // Wrong signer key claiming to be admin
    assert!(rotate_epoch(
        &e1,
        &[vcs0.clone(), vcs1.clone()],
        &[soc0.clone(), soc1.clone()],
        members_e1.clone(),
        policy,
        &member.signing,
        admin.pubkey_hash(),
        &[],
    )
    .is_err());

    // Zero admins must be rejected to prevent bricking the repo
    let no_admins = vec![MemberEntry::from_identities(
        &member,
        &member_dev,
        Role::Member,
    )];
    assert!(rotate_epoch(
        &e1,
        &[vcs0.clone(), vcs1.clone()],
        &[soc0.clone(), soc1.clone()],
        no_admins,
        policy,
        &admin.signing,
        admin.pubkey_hash(),
        &[],
    )
    .is_err());

    // Duplicate user_pubkey_hash must be rejected
    let dup_members = vec![
        MemberEntry::from_identities(&admin, &admin_dev, Role::Admin),
        MemberEntry::from_identities(&member, &member_dev, Role::Member),
        MemberEntry::from_identities(&member, &outsider_dev, Role::ReadOnly),
    ];
    assert!(rotate_epoch(
        &e1,
        &[vcs0.clone(), vcs1.clone()],
        &[soc0.clone(), soc1.clone()],
        dup_members,
        policy,
        &admin.signing,
        admin.pubkey_hash(),
        &[],
    )
    .is_err());

    // Spoofed user_public whose pubkey_hash doesn't match user_pubkey_hash must be rejected
    let mut spoofed = MemberEntry::from_identities(&admin, &admin_dev, Role::Admin);
    spoofed.user_public = outsider.public_bundle();
    assert!(rotate_epoch(
        &e1,
        &[vcs0.clone(), vcs1.clone()],
        &[soc0.clone(), soc1.clone()],
        vec![spoofed],
        policy,
        &admin.signing,
        admin.pubkey_hash(),
        &[],
    )
    .is_err());

    // Verification rejects missing prev, wrong repo_id, skipped epoch, wrong prev_transition_hash
    assert!(verify_epoch_bundle(&e1, None).is_err());
    let (other_e0, _, _) =
        create_initial_epoch(Uuid::new_v4(), &admin, &admin_dev, policy).unwrap();
    assert!(verify_epoch_bundle(&e1, Some(&other_e0)).is_err());

    let mut skipped_epoch = e1.clone();
    skipped_epoch.epoch = 2;
    assert!(verify_epoch_bundle(&skipped_epoch, Some(&e0)).is_err());

    let mut bad_prev_hash = e1.clone();
    bad_prev_hash.prev_transition_hash = Some([0xFFu8; 32]);
    assert!(verify_epoch_bundle(&bad_prev_hash, Some(&e0)).is_err());

    // Tampered policy, swapped VCS/SOCIAL slots, and tampered member role must fail verification
    let mut bad_policy = e1.clone();
    bad_policy.policy.strict_human_presence = true;
    assert!(verify_epoch_bundle(&bad_policy, Some(&e0)).is_err());

    let mut swapped_slots = e1.clone();
    std::mem::swap(
        &mut swapped_slots.vcs_key_slots,
        &mut swapped_slots.social_key_slots,
    );
    assert!(verify_epoch_bundle(&swapped_slots, Some(&e0)).is_err());

    let mut escalated_role = e1.clone();
    escalated_role.members[1].role = Role::Admin;
    assert!(verify_epoch_bundle(&escalated_role, Some(&e0)).is_err());

    // Forged non-admin author claim fails verification even if e1 was otherwise valid
    let mut forged_author = e1.clone();
    forged_author.author_pubkey_hash = member.pubkey_hash();
    assert!(verify_epoch_bundle(&forged_author, Some(&e0)).is_err());

    // Admin handoff (old admin promotes member to Admin and removes self) succeeds cleanly
    let handoff_members = vec![MemberEntry::from_identities(
        &member,
        &member_dev,
        Role::Admin,
    )];
    let (e2, _vcs2, _soc2) = rotate_epoch(
        &e1,
        &[vcs0, vcs1],
        &[soc0, soc1],
        handoff_members,
        policy,
        &admin.signing,
        admin.pubkey_hash(),
        &[member.pubkey_hash()],
    )
    .unwrap();
    assert!(verify_epoch_bundle(&e2, Some(&e1)).is_ok());
    assert_eq!(e2.member_role(&admin.pubkey_hash()), None);
    assert_eq!(e2.member_role(&member.pubkey_hash()), Some(Role::Admin));
    assert!(unwrap_epoch_keys_for_member(&e2, &admin.recovery_kem).is_err());
    assert!(unwrap_epoch_keys_for_member(&e2, &member_dev.kem).is_ok());
    let _ = outsider_dev;
}

#[test]
fn forged_signed_bundle_cannot_bypass_membership_invariants() {
    let admin = UserRootIdentity::generate();
    let admin_dev = DeviceIdentity::generate();
    let member = UserRootIdentity::generate();
    let member_dev = DeviceIdentity::generate();
    let outsider = UserRootIdentity::generate();
    let repo_id = Uuid::new_v4();
    let policy = RepoPolicy {
        social_history: SocialHistoryPolicy::FromJoin,
        code_history: CodeHistoryPolicy::FreshBaseline,
        strict_human_presence: false,
    };

    let (e0, vcs0, soc0) = create_initial_epoch(repo_id, &admin, &admin_dev, policy).unwrap();
    let (e1, _vcs1, _soc1) = rotate_epoch(
        &e0,
        std::slice::from_ref(&vcs0),
        &[soc0],
        vec![
            MemberEntry::from_identities(&admin, &admin_dev, Role::Admin),
            MemberEntry::from_identities(&member, &member_dev, Role::Member),
        ],
        policy,
        &admin.signing,
        admin.pubkey_hash(),
        &[],
    )
    .unwrap();

    // Helper closure to re-sign a mutated bundle with a chosen signer over canonical signable bytes.
    let resign = |mut b: EpochBundle, signer: &ng_crypto::HybridSigningKeypair| -> EpochBundle {
        #[derive(serde::Serialize)]
        struct Signable<'a> {
            repo_id: Uuid,
            epoch: u64,
            prev_transition_hash: Option<[u8; 32]>,
            policy: RepoPolicy,
            members: &'a [MemberEntry],
            vcs_key_slots: &'a [WrappedKeySlot],
            social_key_slots: &'a [WrappedKeySlot],
            social_history_key_slots: &'a [WrappedKeySlot],
            encrypted_vcs_history_bag: &'a Option<EncryptedEnvelope>,
            encrypted_social_history_bag: &'a Option<EncryptedEnvelope>,
            author_pubkey_hash: [u8; 32],
        }
        let signable = Signable {
            repo_id: b.repo_id,
            epoch: b.epoch,
            prev_transition_hash: b.prev_transition_hash,
            policy: b.policy,
            members: &b.members,
            vcs_key_slots: &b.vcs_key_slots,
            social_key_slots: &b.social_key_slots,
            social_history_key_slots: &b.social_history_key_slots,
            encrypted_vcs_history_bag: &b.encrypted_vcs_history_bag,
            encrypted_social_history_bag: &b.encrypted_social_history_bag,
            author_pubkey_hash: b.author_pubkey_hash,
        };
        let bytes = postcard::to_stdvec(&signable).unwrap();
        b.signature = signer.sign("netground-v1-epoch-transition", &bytes);
        b
    };

    // Properly signed by Member (not Admin) must be rejected by verify_epoch_bundle
    let mut by_member = e1.clone();
    by_member.author_pubkey_hash = member.pubkey_hash();
    let by_member = resign(by_member, &member.signing);
    assert!(verify_epoch_bundle(&by_member, Some(&e0)).is_err());

    // Properly signed by Admin, but carries a rogue VCS key slot for an outsider
    let mut rogue_slot = e1.clone();
    rogue_slot.vcs_key_slots.push(
        wrap_secret_for_recipient(
            repo_id,
            1,
            outsider.recovery_kem.public_key(),
            vcs0.secret_bytes(),
        )
        .unwrap(),
    );
    let rogue_slot = resign(rogue_slot, &admin.signing);
    assert!(verify_epoch_bundle(&rogue_slot, Some(&e0)).is_err());

    // Properly signed by Admin, but FreshBaseline illegally carries a VCS history bag
    let mut bad_baseline = e1;
    let dummy_env = seal_envelope(
        &[0x42u8; 32],
        AadContext {
            protocol_version: PROTOCOL_VERSION,
            repo_id,
            epoch: 1,
            object_type: ObjectType::KeyBag,
        },
        b"history",
    )
    .unwrap();
    bad_baseline.encrypted_vcs_history_bag = Some(dummy_env);
    let bad_baseline = resign(bad_baseline, &admin.signing);
    assert!(verify_epoch_bundle(&bad_baseline, Some(&e0)).is_err());
}

fn resign_epoch_bundle(
    mut b: EpochBundle,
    signer: &ng_crypto::HybridSigningKeypair,
) -> EpochBundle {
    #[derive(serde::Serialize)]
    struct Signable<'a> {
        repo_id: Uuid,
        epoch: u64,
        prev_transition_hash: Option<[u8; 32]>,
        policy: RepoPolicy,
        members: &'a [MemberEntry],
        vcs_key_slots: &'a [WrappedKeySlot],
        social_key_slots: &'a [WrappedKeySlot],
        social_history_key_slots: &'a [WrappedKeySlot],
        encrypted_vcs_history_bag: &'a Option<EncryptedEnvelope>,
        encrypted_social_history_bag: &'a Option<EncryptedEnvelope>,
        author_pubkey_hash: [u8; 32],
    }
    let signable = Signable {
        repo_id: b.repo_id,
        epoch: b.epoch,
        prev_transition_hash: b.prev_transition_hash,
        policy: b.policy,
        members: &b.members,
        vcs_key_slots: &b.vcs_key_slots,
        social_key_slots: &b.social_key_slots,
        social_history_key_slots: &b.social_history_key_slots,
        encrypted_vcs_history_bag: &b.encrypted_vcs_history_bag,
        encrypted_social_history_bag: &b.encrypted_social_history_bag,
        author_pubkey_hash: b.author_pubkey_hash,
    };
    let bytes = postcard::to_stdvec(&signable).unwrap();
    b.signature = signer.sign(ng_crypto::EPOCH_TRANSITION_SIG_DOMAIN, &bytes);
    b
}

#[test]
fn tampered_history_keybags_and_slots_fail_closed() {
    let admin = UserRootIdentity::generate();
    let admin_dev = DeviceIdentity::generate();
    let bob = UserRootIdentity::generate();
    let bob_dev = DeviceIdentity::generate();
    let repo_id = Uuid::new_v4();
    let policy = RepoPolicy {
        social_history: SocialHistoryPolicy::FromJoin,
        code_history: CodeHistoryPolicy::Full,
        strict_human_presence: false,
    };

    let (e0, vcs0, soc0) = create_initial_epoch(repo_id, &admin, &admin_dev, policy).unwrap();
    let (e1, _vcs1, _soc1) = rotate_epoch(
        &e0,
        &[vcs0],
        &[soc0],
        vec![
            MemberEntry::from_identities(&admin, &admin_dev, Role::Admin),
            MemberEntry::from_identities(&bob, &bob_dev, Role::Member),
        ],
        policy,
        &admin.signing,
        admin.pubkey_hash(),
        &[admin.pubkey_hash()],
    )
    .unwrap();
    assert!(unwrap_epoch_keys_for_member(&e1, &admin.recovery_kem).is_ok());

    // Tampered social_history_key_slots entry for authorized recipient fails closed
    let mut bad_soc_slot = e1.clone();
    let admin_recovery_hash = admin.recovery_kem.public_key().key_hash();
    let slot = bad_soc_slot
        .social_history_key_slots
        .iter_mut()
        .find(|s| s.recipient_key_hash == admin_recovery_hash)
        .unwrap();
    slot.wrapped_key.ciphertext[0] ^= 0x01;
    assert_eq!(
        unwrap_epoch_keys_for_member(&bad_soc_slot, &admin.recovery_kem).unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    // Tampered encrypted_social_history_bag fails closed
    let mut bad_soc_bag = e1.clone();
    bad_soc_bag
        .encrypted_social_history_bag
        .as_mut()
        .unwrap()
        .ciphertext[0] ^= 0x01;
    assert_eq!(
        unwrap_epoch_keys_for_member(&bad_soc_bag, &admin.recovery_kem).unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    // Tampered encrypted_vcs_history_bag fails closed
    let mut bad_vcs_bag = e1;
    bad_vcs_bag
        .encrypted_vcs_history_bag
        .as_mut()
        .unwrap()
        .ciphertext[0] ^= 0x01;
    assert_eq!(
        unwrap_epoch_keys_for_member(&bad_vcs_bag, &admin.recovery_kem).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
}

#[test]
fn demoted_admin_and_removed_admin_device_cannot_sign_next_epoch() {
    let admin = UserRootIdentity::generate();
    let admin_dev1 = DeviceIdentity::generate();
    let admin_dev2 = DeviceIdentity::generate();
    let co_admin = UserRootIdentity::generate();
    let co_admin_dev = DeviceIdentity::generate();
    let repo_id = Uuid::new_v4();
    let policy = RepoPolicy {
        social_history: SocialHistoryPolicy::Full,
        code_history: CodeHistoryPolicy::Full,
        strict_human_presence: false,
    };

    let (e0, vcs0, soc0) = create_initial_epoch(repo_id, &admin, &admin_dev1, policy).unwrap();

    // Epoch 1: demote `admin` to Member, promote `co_admin` to Admin with only `co_admin_dev`
    let (e1_demoted, vcs1, soc1) = rotate_epoch(
        &e0,
        std::slice::from_ref(&vcs0),
        std::slice::from_ref(&soc0),
        vec![
            MemberEntry::from_identities(&admin, &admin_dev1, Role::Member),
            MemberEntry::from_identities(&co_admin, &co_admin_dev, Role::Admin),
        ],
        policy,
        &admin.signing,
        admin.pubkey_hash(),
        &[],
    )
    .unwrap();
    assert!(verify_epoch_bundle(&e1_demoted, Some(&e0)).is_ok());

    // Reference valid epoch 2 signed by current Admin `co_admin`
    let (e2_valid, _, _) = rotate_epoch(
        &e1_demoted,
        &[vcs0.clone(), vcs1.clone()],
        &[soc0.clone(), soc1.clone()],
        vec![
            MemberEntry::from_identities(&admin, &admin_dev1, Role::Member),
            MemberEntry::from_identities(&co_admin, &co_admin_dev, Role::Admin),
        ],
        policy,
        &co_admin.signing,
        co_admin.pubkey_hash(),
        &[],
    )
    .unwrap();
    assert!(verify_epoch_bundle(&e2_valid, Some(&e1_demoted)).is_ok());

    // Demoted admin rejected by both rotate_epoch and verify_epoch_bundle
    assert!(rotate_epoch(
        &e1_demoted,
        &[vcs0.clone(), vcs1.clone()],
        &[soc0.clone(), soc1.clone()],
        vec![MemberEntry::from_identities(
            &co_admin,
            &co_admin_dev,
            Role::Admin,
        )],
        policy,
        &admin.signing,
        admin.pubkey_hash(),
        &[],
    )
    .is_err());
    let mut forged_by_demoted = e2_valid;
    forged_by_demoted.author_pubkey_hash = admin.pubkey_hash();
    let forged_by_demoted = resign_epoch_bundle(forged_by_demoted, &admin.signing);
    assert!(verify_epoch_bundle(&forged_by_demoted, Some(&e1_demoted)).is_err());

    // Epoch 1 (alternate branch): keep `admin` as Admin, replace `admin_dev1` with `admin_dev2`
    let (e1_dev_replaced, vcs1b, soc1b) = rotate_epoch(
        &e0,
        std::slice::from_ref(&vcs0),
        std::slice::from_ref(&soc0),
        vec![MemberEntry::from_identities(
            &admin,
            &admin_dev2,
            Role::Admin,
        )],
        policy,
        &admin_dev1.signing,
        admin.pubkey_hash(),
        &[],
    )
    .unwrap();
    assert!(verify_epoch_bundle(&e1_dev_replaced, Some(&e0)).is_ok());

    // Active replacement device `admin_dev2` can sign epoch 2
    let (e2_by_dev2, _, _) = rotate_epoch(
        &e1_dev_replaced,
        &[vcs0.clone(), vcs1b.clone()],
        &[soc0.clone(), soc1b.clone()],
        vec![MemberEntry::from_identities(
            &admin,
            &admin_dev2,
            Role::Admin,
        )],
        policy,
        &admin_dev2.signing,
        admin.pubkey_hash(),
        &[],
    )
    .unwrap();
    assert!(verify_epoch_bundle(&e2_by_dev2, Some(&e1_dev_replaced)).is_ok());

    // Removed device `admin_dev1` rejected by both rotate_epoch and verify_epoch_bundle
    assert!(rotate_epoch(
        &e1_dev_replaced,
        &[vcs0, vcs1b],
        &[soc0, soc1b],
        vec![MemberEntry::from_identities(
            &admin,
            &admin_dev2,
            Role::Admin,
        )],
        policy,
        &admin_dev1.signing,
        admin.pubkey_hash(),
        &[],
    )
    .is_err());
    let forged_by_removed_dev = resign_epoch_bundle(e2_by_dev2, &admin_dev1.signing);
    assert!(verify_epoch_bundle(&forged_by_removed_dev, Some(&e1_dev_replaced)).is_err());
}

#[test]
fn forged_signed_bundle_rejects_slot_and_member_invariant_violations() {
    let admin = UserRootIdentity::generate();
    let admin_dev = DeviceIdentity::generate();
    let bob = UserRootIdentity::generate();
    let bob_dev = DeviceIdentity::generate();
    let bob_dev2 = DeviceIdentity::generate();
    let repo_id = Uuid::new_v4();
    let policy = RepoPolicy {
        social_history: SocialHistoryPolicy::Full,
        code_history: CodeHistoryPolicy::Full,
        strict_human_presence: false,
    };

    let (e0, vcs0, soc0) = create_initial_epoch(repo_id, &admin, &admin_dev, policy).unwrap();
    let (e1, _vcs1, _soc1) = rotate_epoch(
        &e0,
        &[vcs0],
        &[soc0],
        vec![
            MemberEntry::from_identities(&admin, &admin_dev, Role::Admin),
            MemberEntry::from_identities(&bob, &bob_dev, Role::Member),
        ],
        policy,
        &admin.signing,
        admin.pubkey_hash(),
        &[],
    )
    .unwrap();
    assert!(verify_epoch_bundle(&e1, Some(&e0)).is_ok());

    // Zero admins (all members downgraded to Member)
    let mut zero_admins = e1.clone();
    zero_admins.members[0].role = Role::Member;
    let zero_admins = resign_epoch_bundle(zero_admins, &admin.signing);
    assert!(verify_epoch_bundle(&zero_admins, Some(&e0)).is_err());

    // Duplicate user_pubkey_hash in members
    let mut dup_user = e1.clone();
    dup_user.members.push(MemberEntry::from_identities(
        &bob,
        &bob_dev2,
        Role::ReadOnly,
    ));
    let dup_user = resign_epoch_bundle(dup_user, &admin.signing);
    assert!(verify_epoch_bundle(&dup_user, Some(&e0)).is_err());

    // Duplicate recipient_key_hash in vcs_key_slots, social_key_slots, and social_history_key_slots
    let mut dup_vcs_slot = e1.clone();
    dup_vcs_slot
        .vcs_key_slots
        .push(dup_vcs_slot.vcs_key_slots[0].clone());
    let dup_vcs_slot = resign_epoch_bundle(dup_vcs_slot, &admin.signing);
    assert!(verify_epoch_bundle(&dup_vcs_slot, Some(&e0)).is_err());

    let mut dup_soc_slot = e1.clone();
    dup_soc_slot
        .social_key_slots
        .push(dup_soc_slot.social_key_slots[0].clone());
    let dup_soc_slot = resign_epoch_bundle(dup_soc_slot, &admin.signing);
    assert!(verify_epoch_bundle(&dup_soc_slot, Some(&e0)).is_err());

    let mut dup_soc_hist_slot = e1.clone();
    dup_soc_hist_slot
        .social_history_key_slots
        .push(dup_soc_hist_slot.social_history_key_slots[0].clone());
    let dup_soc_hist_slot = resign_epoch_bundle(dup_soc_hist_slot, &admin.signing);
    assert!(verify_epoch_bundle(&dup_soc_hist_slot, Some(&e0)).is_err());

    // Missing member recovery KEM slot in vcs_key_slots
    let bob_recovery_hash = bob.recovery_kem.public_key().key_hash();
    let mut missing_vcs_recovery = e1.clone();
    missing_vcs_recovery
        .vcs_key_slots
        .retain(|s| s.recipient_key_hash != bob_recovery_hash);
    let missing_vcs_recovery = resign_epoch_bundle(missing_vcs_recovery, &admin.signing);
    assert!(verify_epoch_bundle(&missing_vcs_recovery, Some(&e0)).is_err());

    // Missing member device KEM slot in social_key_slots
    let bob_dev_hash = bob_dev.kem.public_key().key_hash();
    let mut missing_soc_dev = e1.clone();
    missing_soc_dev
        .social_key_slots
        .retain(|s| s.recipient_key_hash != bob_dev_hash);
    let missing_soc_dev = resign_epoch_bundle(missing_soc_dev, &admin.signing);
    assert!(verify_epoch_bundle(&missing_soc_dev, Some(&e0)).is_err());

    // Full social history policy with missing member recovery slot in social_history_key_slots
    let mut missing_soc_hist = e1.clone();
    missing_soc_hist
        .social_history_key_slots
        .retain(|s| s.recipient_key_hash != bob_recovery_hash);
    let missing_soc_hist = resign_epoch_bundle(missing_soc_hist, &admin.signing);
    assert!(verify_epoch_bundle(&missing_soc_hist, Some(&e0)).is_err());

    // Orphaned encrypted_social_history_bag with empty social_history_key_slots
    let mut orphaned_bag = e1.clone();
    orphaned_bag.policy.social_history = SocialHistoryPolicy::FromJoin;
    orphaned_bag.social_history_key_slots.clear();
    let orphaned_bag = resign_epoch_bundle(orphaned_bag, &admin.signing);
    assert!(verify_epoch_bundle(&orphaned_bag, Some(&e0)).is_err());

    // social_history_key_slots present without encrypted_social_history_bag
    let mut orphaned_slots = e1;
    orphaned_slots.encrypted_social_history_bag = None;
    let orphaned_slots = resign_epoch_bundle(orphaned_slots, &admin.signing);
    assert!(verify_epoch_bundle(&orphaned_slots, Some(&e0)).is_err());
}

#[test]
fn invite_grant_and_revocation_enforce_roles_bounds_audience_and_expiry() {
    use ng_crypto::{
        check_invite_grant_usable, create_invite_grant, create_invite_revocation,
        verify_invite_grant, verify_invite_revocation, InviteRevocationReason,
        MAX_INVITE_NOTE_CHARS, MAX_INVITE_TTL_SECS, MAX_INVITE_USES,
    };

    assert_eq!(ObjectType::InviteGrant as u8, 13);
    assert_eq!(ObjectType::InviteRevocation as u8, 14);

    let admin = UserRootIdentity::generate();
    let admin_dev = DeviceIdentity::generate();
    let member = UserRootIdentity::generate();
    let member_dev = DeviceIdentity::generate();
    let moderator = UserRootIdentity::generate();
    let moderator_dev = DeviceIdentity::generate();
    let reader = UserRootIdentity::generate();
    let reader_dev = DeviceIdentity::generate();
    let outsider = UserRootIdentity::generate();

    let repo_id = Uuid::new_v4();
    let policy = RepoPolicy::default();
    let (e0, vcs0, soc0) = create_initial_epoch(repo_id, &admin, &admin_dev, policy).unwrap();
    let (e1, _vcs1, _soc1) = rotate_epoch(
        &e0,
        &[vcs0],
        &[soc0],
        vec![
            MemberEntry::from_identities(&admin, &admin_dev, Role::Admin),
            MemberEntry::from_identities(&member, &member_dev, Role::Member),
            MemberEntry::from_identities(&moderator, &moderator_dev, Role::Moderator),
            MemberEntry::from_identities(&reader, &reader_dev, Role::ReadOnly),
        ],
        policy,
        &admin.signing,
        admin.pubkey_hash(),
        &[],
    )
    .unwrap();

    let now = 1_700_000_000i64;
    let expires = now + 3600;

    // Non-admins cannot issue grants (root or device keys).
    for (u, d) in [
        (&member, &member_dev),
        (&moderator, &moderator_dev),
        (&reader, &reader_dev),
    ] {
        assert!(create_invite_grant(
            &e1,
            Role::Member,
            None,
            now,
            expires,
            1,
            "bad".into(),
            &u.signing,
            u.pubkey_hash()
        )
        .is_err());
        assert!(create_invite_grant(
            &e1,
            Role::Member,
            None,
            now,
            expires,
            1,
            "bad".into(),
            &d.signing,
            u.pubkey_hash()
        )
        .is_err());
    }

    // Bounds validation: TTL, max_uses, control/bidi chars, note length.
    for (exp, uses, note) in [
        (now, 1, "zero ttl"),
        (now - 1, 1, "neg ttl"),
        (now + MAX_INVITE_TTL_SECS + 1, 1, "too long ttl"),
        (expires, 0, "zero uses"),
        (expires, MAX_INVITE_USES + 1, "too many uses"),
        (expires, 1, "bad\nctrl"),
        (expires, 1, "bad\u{202e}bidi"),
    ] {
        assert!(create_invite_grant(
            &e1,
            Role::Member,
            None,
            now,
            exp,
            uses,
            note.into(),
            &admin_dev.signing,
            admin.pubkey_hash()
        )
        .is_err());
    }
    let too_long_note = "a".repeat(MAX_INVITE_NOTE_CHARS + 1);
    assert!(create_invite_grant(
        &e1,
        Role::Member,
        None,
        now,
        expires,
        1,
        too_long_note,
        &admin_dev.signing,
        admin.pubkey_hash()
    )
    .is_err());

    // Valid audience-bound grant signed by admin device key.
    let bound = create_invite_grant(
        &e1,
        Role::Member,
        Some(outsider.pubkey_hash()),
        now,
        expires,
        1,
        "  Welcome  ".into(),
        &admin_dev.signing,
        admin.pubkey_hash(),
    )
    .unwrap();
    assert_eq!(bound.note, "Welcome");
    verify_invite_grant(&bound, &e1).unwrap();
    assert!(verify_invite_grant(&bound, &e0).is_err());
    let h1 = bound.grant_hash();

    // Tampered field fails verification and changes hash.
    let mut tampered = bound.clone();
    tampered.role = Role::Admin;
    assert_ne!(tampered.grant_hash(), h1);
    assert!(verify_invite_grant(&tampered, &e1).is_err());

    // Usability checks: happy path, expiry boundary, exhausted/replay, wrong audience, revoked.
    check_invite_grant_usable(&bound, outsider.pubkey_hash(), now, 0, false).unwrap();
    assert!(check_invite_grant_usable(&bound, outsider.pubkey_hash(), expires, 0, false).is_err());
    assert!(
        check_invite_grant_usable(&bound, outsider.pubkey_hash(), expires + 1, 0, false).is_err()
    );
    assert!(check_invite_grant_usable(&bound, outsider.pubkey_hash(), now, 1, false).is_err());
    assert!(check_invite_grant_usable(&bound, member.pubkey_hash(), now, 0, false).is_err());
    assert!(check_invite_grant_usable(&bound, outsider.pubkey_hash(), now, 0, true).is_err());

    // Open grant allows any candidate while unexpired and under max_uses.
    let open = create_invite_grant(
        &e1,
        Role::ReadOnly,
        None,
        now,
        expires,
        2,
        "Open link".into(),
        &admin.signing,
        admin.pubkey_hash(),
    )
    .unwrap();
    verify_invite_grant(&open, &e1).unwrap();
    check_invite_grant_usable(&open, member.pubkey_hash(), now, 0, false).unwrap();
    check_invite_grant_usable(&open, outsider.pubkey_hash(), now, 1, false).unwrap();
    assert!(check_invite_grant_usable(&open, outsider.pubkey_hash(), now, 2, false).is_err());

    // Revocation: non-admins fail, admin succeeds, tampered fails.
    assert!(create_invite_revocation(
        &e1,
        bound.invite_id,
        now + 10,
        InviteRevocationReason::Leaked,
        &moderator.signing,
        moderator.pubkey_hash()
    )
    .is_err());
    let rev = create_invite_revocation(
        &e1,
        bound.invite_id,
        now + 10,
        InviteRevocationReason::Leaked,
        &admin_dev.signing,
        admin.pubkey_hash(),
    )
    .unwrap();
    verify_invite_revocation(&rev, &e1).unwrap();
    assert!(verify_invite_revocation(&rev, &e0).is_err());
    let mut bad_rev = rev;
    bad_rev.reason = InviteRevocationReason::Manual;
    assert!(verify_invite_revocation(&bad_rev, &e1).is_err());
}

#[test]
fn private_channel_epoch_keys_rotation_isolation_and_recovery_unwrap() {
    use ng_crypto::{
        create_private_channel_epoch, open_private_channel_message, open_private_channel_metadata,
        rotate_private_channel_epoch, seal_private_channel_message, unwrap_channel_epoch_keys,
        verify_channel_epoch_bundle, ChannelEpochBundle, PrivateChannelMetadata,
        CHANNEL_EPOCH_SIG_DOMAIN,
    };

    assert_eq!(ObjectType::ChannelEpochBundle as u8, 15);
    assert_eq!(ObjectType::ChannelMessage as u8, 16);
    assert_eq!(ObjectType::ChannelHistoryBag as u8, 17);

    let admin = UserRootIdentity::generate();
    let admin_dev = DeviceIdentity::generate();
    let bob = UserRootIdentity::generate();
    let bob_dev = DeviceIdentity::generate();
    let carol = UserRootIdentity::generate();
    let carol_dev = DeviceIdentity::generate();
    let outsider = UserRootIdentity::generate();
    let outsider_dev = DeviceIdentity::generate();

    let repo_id = Uuid::new_v4();
    let policy = RepoPolicy::default();
    let (e0, vcs0, soc0) = create_initial_epoch(repo_id, &admin, &admin_dev, policy).unwrap();
    let (e1, _vcs1, _soc1) = rotate_epoch(
        &e0,
        &[vcs0],
        &[soc0],
        vec![
            MemberEntry::from_identities(&admin, &admin_dev, Role::Admin),
            MemberEntry::from_identities(&bob, &bob_dev, Role::Member),
            MemberEntry::from_identities(&carol, &carol_dev, Role::Member),
        ],
        policy,
        &admin.signing,
        admin.pubkey_hash(),
        &[],
    )
    .unwrap();

    let meta0 = PrivateChannelMetadata {
        title: "Gizli Tasarım".into(),
        topic: "Sadece çekirdek ekip".into(),
    };

    // Non-admin cannot create a private channel epoch bundle.
    assert!(create_private_channel_epoch(
        &e1,
        "priv-design",
        SocialHistoryPolicy::FromJoin,
        &[admin.pubkey_hash(), bob.pubkey_hash()],
        &meta0,
        &bob.signing,
        bob.pubkey_hash(),
    )
    .is_err());

    // Invalid IDs fail validation.
    assert!(create_private_channel_epoch(
        &e1,
        "design",
        SocialHistoryPolicy::FromJoin,
        &[admin.pubkey_hash()],
        &meta0,
        &admin.signing,
        admin.pubkey_hash(),
    )
    .is_err());

    // Admin creates FromJoin private channel for {admin, bob} (carol excluded).
    let (cb0, ck0) = create_private_channel_epoch(
        &e1,
        "priv-design",
        SocialHistoryPolicy::FromJoin,
        &[bob.pubkey_hash(), admin.pubkey_hash()],
        &meta0,
        &admin_dev.signing,
        admin.pubkey_hash(),
    )
    .unwrap();
    verify_channel_epoch_bundle(&cb0, None, &e1).unwrap();
    assert!(cb0.members.windows(2).all(|w| w[0] < w[1]));

    // Admin and Bob (both device & offline recovery KEM) can unwrap & read metadata.
    let (admin_ck0, admin_hist0) = unwrap_channel_epoch_keys(&cb0, &admin.recovery_kem).unwrap();
    assert!(admin_hist0.is_empty());
    assert_eq!(
        open_private_channel_metadata(&cb0, &admin_ck0).unwrap(),
        meta0
    );
    let (bob_ck0, _) = unwrap_channel_epoch_keys(&cb0, &bob_dev.kem).unwrap();
    assert_eq!(
        open_private_channel_metadata(&cb0, &bob_ck0).unwrap(),
        meta0
    );

    // Carol (project member, not in channel) and outsider cannot unwrap.
    assert_eq!(
        unwrap_channel_epoch_keys(&cb0, &carol_dev.kem).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    assert_eq!(
        unwrap_channel_epoch_keys(&cb0, &outsider_dev.kem).unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    // Message sealing & cross-channel transplant rejection.
    let msg0 =
        seal_private_channel_message(repo_id, "priv-design", &ck0, b"gizli plan v1").unwrap();
    assert_eq!(
        open_private_channel_message(repo_id, "priv-design", &bob_ck0, &msg0).unwrap(),
        b"gizli plan v1"
    );
    assert_eq!(
        open_private_channel_message(repo_id, "priv-other", &bob_ck0, &msg0).unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    // Rogue extra slot appended & re-signed by admin fails verify_channel_epoch_bundle.
    let mut rogue = cb0.clone();
    rogue.channel_key_slots.push(
        ng_crypto::wrap_secret_for_recipient(
            repo_id,
            0,
            outsider.recovery_kem.public_key(),
            ck0.secret_bytes(),
        )
        .unwrap(),
    );
    // Resign helper inline to assert structural rejection even with valid admin signature.
    let resign = |b: &mut ChannelEpochBundle| {
        #[derive(serde::Serialize)]
        struct SigView<'a> {
            object_type: ObjectType,
            repo_id: Uuid,
            channel_id: &'a str,
            channel_epoch: u64,
            prev_channel_transition_hash: Option<[u8; 32]>,
            project_epoch_ref: u64,
            history_policy: SocialHistoryPolicy,
            members: &'a [[u8; 32]],
            channel_key_slots: &'a [ng_crypto::WrappedKeySlot],
            channel_history_key_slots: &'a [ng_crypto::WrappedKeySlot],
            encrypted_history_bag: &'a Option<ng_crypto::EncryptedEnvelope>,
            encrypted_metadata: &'a ng_crypto::EncryptedEnvelope,
            author_pubkey_hash: [u8; 32],
        }
        let bytes = postcard::to_stdvec(&SigView {
            object_type: ObjectType::ChannelEpochBundle,
            repo_id: b.repo_id,
            channel_id: &b.channel_id,
            channel_epoch: b.channel_epoch,
            prev_channel_transition_hash: b.prev_channel_transition_hash,
            project_epoch_ref: b.project_epoch_ref,
            history_policy: b.history_policy,
            members: &b.members,
            channel_key_slots: &b.channel_key_slots,
            channel_history_key_slots: &b.channel_history_key_slots,
            encrypted_history_bag: &b.encrypted_history_bag,
            encrypted_metadata: &b.encrypted_metadata,
            author_pubkey_hash: b.author_pubkey_hash,
        })
        .unwrap();
        b.signature = admin.signing.sign(CHANNEL_EPOCH_SIG_DOMAIN, &bytes);
    };
    resign(&mut rogue);
    assert!(verify_channel_epoch_bundle(&rogue, None, &e1).is_err());

    // Rotate FromJoin channel: remove bob, add carol -> bob cannot unwrap epoch 1;
    // carol cannot read epoch 0 message or obtain history bag.
    let meta1 = PrivateChannelMetadata {
        title: "Gizli Tasarım".into(),
        topic: "Güncel ekip".into(),
    };
    let (cb1, ck1) = rotate_private_channel_epoch(
        &cb0,
        std::slice::from_ref(&ck0),
        &e1,
        &[admin.pubkey_hash(), carol.pubkey_hash()],
        &meta1,
        &admin.signing,
        admin.pubkey_hash(),
    )
    .unwrap();
    verify_channel_epoch_bundle(&cb1, Some(&cb0), &e1).unwrap();
    assert!(cb1.encrypted_history_bag.is_none());
    assert!(cb1.channel_history_key_slots.is_empty());

    assert_eq!(
        unwrap_channel_epoch_keys(&cb1, &bob_dev.kem).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    let (carol_ck1, carol_hist1) = unwrap_channel_epoch_keys(&cb1, &carol_dev.kem).unwrap();
    assert!(carol_hist1.is_empty());
    let msg1 =
        seal_private_channel_message(repo_id, "priv-design", &ck1, b"yeni karar v2").unwrap();
    assert_eq!(
        open_private_channel_message(repo_id, "priv-design", &carol_ck1, &msg1).unwrap(),
        b"yeni karar v2"
    );
    assert_eq!(
        open_private_channel_message(repo_id, "priv-design", &bob_ck0, &msg1).unwrap_err(),
        CryptoError::AuthenticationFailed
    );

    // Full history policy carries history bag to newly added member.
    let (fb0, fk0) = create_private_channel_epoch(
        &e1,
        "priv-full",
        SocialHistoryPolicy::Full,
        &[admin.pubkey_hash(), bob.pubkey_hash()],
        &meta0,
        &admin.signing,
        admin.pubkey_hash(),
    )
    .unwrap();
    let (fb1, _fk1) = rotate_private_channel_epoch(
        &fb0,
        std::slice::from_ref(&fk0),
        &e1,
        &[admin.pubkey_hash(), carol.pubkey_hash()],
        &meta1,
        &admin.signing,
        admin.pubkey_hash(),
    )
    .unwrap();
    verify_channel_epoch_bundle(&fb1, Some(&fb0), &e1).unwrap();
    assert!(fb1.encrypted_history_bag.is_some());
    let (_carol_fk1, carol_fhist) = unwrap_channel_epoch_keys(&fb1, &carol.recovery_kem).unwrap();
    assert_eq!(carol_fhist.len(), 1);
    assert_eq!(carol_fhist[0].channel_epoch, 0);
    assert_eq!(
        unwrap_channel_epoch_keys(&fb1, &bob.recovery_kem).unwrap_err(),
        CryptoError::AuthenticationFailed
    );
    // FromJoin bundle forged with encrypted_history_bag is rejected.
    let mut forged_fromjoin = cb1;
    forged_fromjoin.encrypted_history_bag = fb1.encrypted_history_bag;
    forged_fromjoin.channel_history_key_slots = fb1.channel_history_key_slots;
    resign(&mut forged_fromjoin);
    assert!(verify_channel_epoch_bundle(&forged_fromjoin, Some(&cb0), &e1).is_err());
}

#[test]
fn attachment_chunks_mime_sniffing_scope_isolation_and_filename_validation() {
    use ng_crypto::{
        clean_attachment_filename, open_attachment_chunks, seal_attachment_chunks, sniff_mime,
        AllowedMime, AttachmentScopeKey, ChannelEpochKey, MAX_ATTACHMENT_BYTES,
    };
    use std::collections::HashMap;

    assert_eq!(ObjectType::AttachmentBlob as u8, 18);

    // MIME sniffing: raster formats allowed; SVG/HTML/XML spoof downgraded to octet-stream.
    let valid_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR\x00\x00\x00\x01\x00\x00\x00\x01";
    assert_eq!(sniff_mime(valid_png), AllowedMime::ImagePng);
    assert!(sniff_mime(valid_png).is_safe_raster_preview());
    assert_eq!(sniff_mime(b"\xff\xd8\xff\xe0test"), AllowedMime::ImageJpeg);
    assert_eq!(
        sniff_mime(b"RIFF\x10\x00\x00\x00WEBPxxxx"),
        AllowedMime::ImageWebp
    );
    assert_eq!(sniff_mime(b"%PDF-1.7\n"), AllowedMime::ApplicationPdf);
    assert!(!sniff_mime(b"%PDF-1.7\n").is_safe_raster_preview());
    assert_eq!(sniff_mime(b"plain log line"), AllowedMime::TextPlain);
    assert!(!sniff_mime(b"plain log line").is_safe_raster_preview());
    assert_eq!(
        sniff_mime(b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>"),
        AllowedMime::ApplicationOctetStream
    );
    assert_eq!(
        sniff_mime(b"  <?xml version=\"1.0\"?><svg></svg>"),
        AllowedMime::ApplicationOctetStream
    );
    assert_eq!(
        sniff_mime(b"<!DOCTYPE html><script>alert(1)</script>"),
        AllowedMime::ApplicationOctetStream
    );
    assert!(!sniff_mime(b"<svg></svg>").is_safe_raster_preview());

    // Filename validation: path traversal, bidi, control, reserved Windows names rejected.
    assert_eq!(
        clean_attachment_filename("screen_shot-1.png").unwrap(),
        "screen_shot-1.png"
    );
    for bad in [
        "",
        "../secret.png",
        "dir/file.png",
        "dir\\file.png",
        "C:evil.png",
        "CON",
        "aux.txt",
        "lpt1.png",
        ".hidden",
        "trail.",
        "bad\u{202e}gnp.exe",
        "bad\x00.png",
    ] {
        assert!(
            clean_attachment_filename(bad).is_err(),
            "expected filename to be rejected: {bad:?}"
        );
    }

    // Multi-chunk (> 1 MiB) Social attachment roundtrip, tamper & transplant checks.
    let repo_id = Uuid::new_v4();
    let soc_key = SocialEpochKey::generate(2);
    let priv_key = ChannelEpochKey::generate(0);
    let big_data: Vec<u8> = (0..1_500_000usize).map(|i| b'a' + (i % 26) as u8).collect();
    let (meta, chunks) = seal_attachment_chunks(
        repo_id,
        2,
        "genel",
        "log.txt",
        AttachmentScopeKey::Social(&soc_key),
        &big_data,
    )
    .unwrap();
    assert_eq!(meta.chunk_refs.len(), 2);
    assert_eq!(meta.sniffed_mime, AllowedMime::TextPlain);
    let map: HashMap<_, _> = chunks.into_iter().collect();

    let opened = open_attachment_chunks(
        repo_id,
        2,
        "genel",
        &meta,
        AttachmentScopeKey::Social(&soc_key),
        &map,
    )
    .unwrap();
    assert_eq!(opened, big_data);

    // Cross-channel transplant rejected.
    assert!(open_attachment_chunks(
        repo_id,
        2,
        "duyurular",
        &meta,
        AttachmentScopeKey::Social(&soc_key),
        &map,
    )
    .is_err());

    // Social vs PrivateChannel key separation enforced.
    assert!(open_attachment_chunks(
        repo_id,
        2,
        "genel",
        &meta,
        AttachmentScopeKey::PrivateChannel(&priv_key),
        &map,
    )
    .is_err());

    // Tampered plaintext_blake3 and ciphertext_hash rejected.
    let mut bad_digest = meta.clone();
    bad_digest.plaintext_blake3[0] ^= 0x01;
    assert!(open_attachment_chunks(
        repo_id,
        2,
        "genel",
        &bad_digest,
        AttachmentScopeKey::Social(&soc_key),
        &map,
    )
    .is_err());
    let mut bad_ct = meta.clone();
    bad_ct.chunk_refs[0].ciphertext_hash[0] ^= 0x01;
    assert!(open_attachment_chunks(
        repo_id,
        2,
        "genel",
        &bad_ct,
        AttachmentScopeKey::Social(&soc_key),
        &map,
    )
    .is_err());

    // Chunk reorder rejected.
    let mut reordered = meta;
    reordered.chunk_refs.swap(0, 1);
    assert!(open_attachment_chunks(
        repo_id,
        2,
        "genel",
        &reordered,
        AttachmentScopeKey::Social(&soc_key),
        &map,
    )
    .is_err());

    // Oversized (> 16 MiB) rejected before chunking.
    let too_big = vec![b'x'; (MAX_ATTACHMENT_BYTES as usize) + 1];
    assert!(seal_attachment_chunks(
        repo_id,
        2,
        "genel",
        "huge.bin",
        AttachmentScopeKey::Social(&soc_key),
        &too_big,
    )
    .is_err());
}

#[test]
fn profile_avatar_sanitization_exif_stripping_bounds_and_owner_binding() {
    use ng_crypto::{
        open_profile_avatar, sanitize_and_validate_avatar, seal_profile_avatar, AllowedMime,
        MAX_AVATAR_BYTES,
    };

    assert_eq!(ObjectType::ProfileAvatar as u8, 19);

    let png_chunk = |ctype: &[u8; 4], data: &[u8]| -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(ctype);
        out.extend_from_slice(data);
        out.extend_from_slice(&[0u8; 4]);
        out
    };
    let build_png = |w: u32, h: u32, extra: &[u8]| -> Vec<u8> {
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&w.to_be_bytes());
        ihdr.extend_from_slice(&h.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
        bytes.extend_from_slice(&png_chunk(b"IHDR", &ihdr));
        bytes.extend_from_slice(extra);
        bytes.extend_from_slice(&png_chunk(b"IDAT", &[1, 2, 3, 4]));
        bytes.extend_from_slice(&png_chunk(b"IEND", &[]));
        bytes
    };

    // PNG tEXt and eXIf chunks are stripped cleanly.
    let mut dirty_png_meta = png_chunk(b"tEXt", b"Author\0SECRET_GPS");
    dirty_png_meta.extend_from_slice(&png_chunk(b"eXIf", b"Exif\0\0FAKE"));
    let dirty_png = build_png(64, 64, &dirty_png_meta);
    let clean_png = sanitize_and_validate_avatar(&dirty_png).unwrap();
    assert_eq!(clean_png.mime, AllowedMime::ImagePng);
    assert_eq!((clean_png.width, clean_png.height), (64, 64));
    assert!(!clean_png
        .bytes
        .windows(b"SECRET_GPS".len())
        .any(|w| w == b"SECRET_GPS"));
    assert!(!clean_png.bytes.windows(4).any(|w| w == b"eXIf"));

    // Oversized dimensions (513x64) rejected.
    assert!(sanitize_and_validate_avatar(&build_png(513, 64, &[])).is_err());

    // JPEG APP1 EXIF segment stripped cleanly.
    let mut dirty_jpg = vec![0xFF, 0xD8];
    let exif_payload = b"Exif\0\0GPS_DATA";
    dirty_jpg.extend_from_slice(&[0xFF, 0xE1]);
    dirty_jpg.extend_from_slice(&((exif_payload.len() + 2) as u16).to_be_bytes());
    dirty_jpg.extend_from_slice(exif_payload);
    dirty_jpg.extend_from_slice(&[
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x40, 0x00, 0x40, 0x01, 0x01, 0x11, 0x00,
    ]);
    dirty_jpg.extend_from_slice(&[0xFF, 0xDA, 0x00, 0x04, 0x01, 0x00, 0x12, 0x34, 0xFF, 0xD9]);
    let clean_jpg = sanitize_and_validate_avatar(&dirty_jpg).unwrap();
    assert_eq!(clean_jpg.mime, AllowedMime::ImageJpeg);
    assert_eq!((clean_jpg.width, clean_jpg.height), (64, 64));
    assert!(!clean_jpg
        .bytes
        .windows(b"GPS_DATA".len())
        .any(|w| w == b"GPS_DATA"));

    // WebP EXIF chunk stripped cleanly.
    let mut webp_body = Vec::new();
    webp_body.extend_from_slice(b"VP8L");
    webp_body.extend_from_slice(&5u32.to_le_bytes());
    let bits: u32 = (63) | (63 << 14);
    webp_body.push(0x2F);
    webp_body.extend_from_slice(&bits.to_le_bytes());
    webp_body.push(0); // pad to even
    webp_body.extend_from_slice(b"EXIF");
    webp_body.extend_from_slice(&8u32.to_le_bytes());
    webp_body.extend_from_slice(b"WEBPEXIF");
    let mut dirty_webp = b"RIFF".to_vec();
    dirty_webp.extend_from_slice(&((4 + webp_body.len()) as u32).to_le_bytes());
    dirty_webp.extend_from_slice(b"WEBP");
    dirty_webp.extend_from_slice(&webp_body);
    let clean_webp = sanitize_and_validate_avatar(&dirty_webp).unwrap();
    assert_eq!(clean_webp.mime, AllowedMime::ImageWebp);
    assert_eq!((clean_webp.width, clean_webp.height), (64, 64));
    assert!(!clean_webp
        .bytes
        .windows(b"WEBPEXIF".len())
        .any(|w| w == b"WEBPEXIF"));

    // SVG-as-PNG and oversized > 256 KiB rejected.
    assert!(
        sanitize_and_validate_avatar(b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>").is_err()
    );
    assert!(sanitize_and_validate_avatar(&vec![0u8; MAX_AVATAR_BYTES + 1]).is_err());

    // Seal/open & cross-member spoofing rejection.
    let repo_id = Uuid::new_v4();
    let soc_key = SocialEpochKey::generate(0);
    let alice = [0xAA; 32];
    let bob = [0xBB; 32];
    let (meta, _, env) = seal_profile_avatar(repo_id, 0, alice, &soc_key, &dirty_png).unwrap();
    let opened = open_profile_avatar(repo_id, 0, &alice, &meta, &soc_key, &env).unwrap();
    assert_eq!(opened.bytes, clean_png.bytes);
    assert!(open_profile_avatar(repo_id, 0, &bob, &meta, &soc_key, &env).is_err());
}
