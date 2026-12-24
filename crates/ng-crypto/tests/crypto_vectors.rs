use ng_crypto::{
    open_envelope, seal_envelope, unwrap_secret, wrap_secret_for_recipient, AadContext,
    CodeHistoryPolicy, CryptoError, EncryptedEnvelope, HybridKemKeypair, HybridKemPublicKey,
    ObjectType, SocialEpochKey, SocialHistoryPolicy, VcsEpochKey, WrappedKeySlot, PROTOCOL_VERSION,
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
