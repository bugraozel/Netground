use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::time::Duration;

use ng_crypto::{
    create_initial_epoch, rotate_epoch, seal_envelope, AadContext, DeviceIdentity, MemberEntry,
    ObjectType, RepoPolicy, Role, UserRootIdentity, VcsEpochKey, PROTOCOL_VERSION,
};
use ng_server::{build_router, ServerConfig};
use ng_social::{create_signed_event, SocialEventKind, SocialEventPayload};
use ng_sync::{
    auth_challenge_message, repo_blobs_path, repo_epochs_path, repo_manifest_path,
    repo_social_path, ChallengeRequest, ChallengeResponse, HttpWsTransport, PushEpochRequest,
    PushManifestRequest, PushSocialRequest, SignalKind, SyncError, SyncTransport, VerifyRequest,
    AUTH_CHALLENGE_SIG_DOMAIN, ROUTE_AUTH_CHALLENGE, ROUTE_AUTH_VERIFY,
};
use ng_vcs::{
    create_signed_manifest, decrypt_and_join_pack, split_and_encrypt_pack, ManifestPayload,
    MAX_CHUNK_BYTES,
};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

async fn spawn_server(
    invite_code: Option<String>,
) -> (SocketAddr, TempDir, tokio::task::JoinHandle<()>) {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("server.db");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());
    let blob_dir = tmp.path().join("blobs");
    let config = ServerConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        db_url,
        blob_dir,
        registration_invite_code: invite_code,
    };
    let router = build_router(config).await.expect("build_router");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (addr, tmp, handle)
}

async fn register_and_auth(
    base_url: &str,
    root: &UserRootIdentity,
    invite_code: Option<&str>,
) -> HttpWsTransport {
    let client = HttpWsTransport::new(base_url);
    client
        .register_identity(
            root.pubkey_hash(),
            root.signing.verifying_key(),
            invite_code,
        )
        .await
        .expect("register");
    client
        .authenticate(root.pubkey_hash(), &root.signing)
        .await
        .expect("authenticate");
    client
}

async fn raw_post_json(
    addr: SocketAddr,
    path: &str,
    bearer: Option<&str>,
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("tcp connect");
    let auth_hdr = match bearer {
        Some(t) => format!("Authorization: Bearer {t}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{auth_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.expect("write req");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).await.expect("read resp");
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .expect("HTTP status code");
    (status, body_part.to_owned())
}

#[tokio::test]
async fn server_enforces_pqc_auth_cas_conflict_and_revocation() {
    let (addr, _tmp, handle) = spawn_server(None).await;
    let base_url = format!("http://{addr}");

    let alice_root = UserRootIdentity::generate();
    let alice_dev = DeviceIdentity::generate();
    let bob_root = UserRootIdentity::generate();
    let bob_dev = DeviceIdentity::generate();

    let alice = register_and_auth(&base_url, &alice_root, None).await;
    let bob = register_and_auth(&base_url, &bob_root, None).await;

    let repo_id = Uuid::new_v4();
    let (e0, vcs0, soc0) =
        create_initial_epoch(repo_id, &alice_root, &alice_dev, RepoPolicy::default()).unwrap();
    alice.create_repo(&e0).await.expect("create_repo");

    let members_e1 = vec![
        MemberEntry::from_identities(&alice_root, &alice_dev, Role::Admin),
        MemberEntry::from_identities(&bob_root, &bob_dev, Role::Member),
    ];
    let (e1, vcs1, soc1) = rotate_epoch(
        &e0,
        std::slice::from_ref(&vcs0),
        std::slice::from_ref(&soc0),
        members_e1,
        RepoPolicy::default(),
        &alice_root.signing,
        alice_root.pubkey_hash(),
        &[],
    )
    .unwrap();
    alice.push_epoch(0, &e1).await.expect("invite bob epoch 1");

    assert!(bob.supports_chat_moderation(repo_id).await.unwrap());
    let unauthorized_moderation = create_signed_event(
        repo_id,
        &soc1,
        1,
        None,
        &SocialEventPayload {
            author_display_hint: "bob".into(),
            created_at_unix: 1,
            kind: SocialEventKind::ChatVisibility {
                target: [13; 32],
                generation: 1,
                hidden: true,
            },
        },
        &bob_dev.signing,
        bob_root.pubkey_hash(),
    )
    .unwrap();
    assert_eq!(
        bob.push_social_event(0, &unauthorized_moderation)
            .await
            .unwrap_err(),
        SyncError::Forbidden,
    );

    // Subscribe Bob over WebSocket while active.
    let mut bob_rx = bob
        .subscribe_repo_signals(repo_id)
        .await
        .expect("bob ws subscribe");

    // Alice pushes manifest seq=1 (expected_seq=0) -> Ok
    let m1_alice = create_signed_manifest(
        repo_id,
        &vcs1,
        1,
        None,
        &ManifestPayload {
            repo_name: "secret-app".into(),
            refs: BTreeMap::from([("refs/heads/main".into(), "a".repeat(40))]),
            pack_manifest: vec![],
        },
        &alice_root.signing,
        alice_root.pubkey_hash(),
    )
    .unwrap();
    alice
        .push_manifest_cas(0, &m1_alice)
        .await
        .expect("alice manifest seq=1");

    let sig = tokio::time::timeout(Duration::from_secs(3), bob_rx.recv())
        .await
        .expect("ws timeout")
        .expect("ws signal");
    assert_eq!(sig.repo_id, repo_id);
    assert_eq!(sig.kind, SignalKind::ManifestUpdated);
    assert_eq!(sig.seq, 1);

    // Bob concurrently pushes manifest seq=1 (expected_seq=0) -> ConflictRequiresFetch { server_seq: 1 }
    let m1_bob = create_signed_manifest(
        repo_id,
        &vcs1,
        1,
        None,
        &ManifestPayload {
            repo_name: "secret-app".into(),
            refs: BTreeMap::from([("refs/heads/main".into(), "b".repeat(40))]),
            pack_manifest: vec![],
        },
        &bob_root.signing,
        bob_root.pubkey_hash(),
    )
    .unwrap();
    assert_eq!(
        bob.push_manifest_cas(0, &m1_bob).await.unwrap_err(),
        SyncError::ConflictRequiresFetch { server_seq: 1 }
    );

    // Alice pushes social event seq=1 (expected_seq=0) -> Ok
    let s1_alice = create_signed_event(
        repo_id,
        &soc1,
        1,
        None,
        &SocialEventPayload {
            author_display_hint: "alice".into(),
            created_at_unix: 1_766_580_000,
            kind: SocialEventKind::ChatNote {
                message: "knk güncelledim".into(),
                mentions: vec!["bob".into()],
            },
        },
        &alice_root.signing,
        alice_root.pubkey_hash(),
    )
    .unwrap();
    alice
        .push_social_event(0, &s1_alice)
        .await
        .expect("alice social seq=1");

    let sig = tokio::time::timeout(Duration::from_secs(3), bob_rx.recv())
        .await
        .expect("ws timeout")
        .expect("ws signal");
    assert_eq!(sig.repo_id, repo_id);
    assert_eq!(sig.kind, SignalKind::SocialEventAppended);
    assert_eq!(sig.seq, 1);

    // Bob concurrently pushes social event seq=1 (expected_seq=0) -> ConflictRequiresFetch { server_seq: 1 }
    let s1_bob = create_signed_event(
        repo_id,
        &soc1,
        1,
        None,
        &SocialEventPayload {
            author_display_hint: "bob".into(),
            created_at_unix: 1_766_580_001,
            kind: SocialEventKind::ChatNote {
                message: "concurrent ping".into(),
                mentions: vec![],
            },
        },
        &bob_root.signing,
        bob_root.pubkey_hash(),
    )
    .unwrap();
    assert_eq!(
        bob.push_social_event(0, &s1_bob).await.unwrap_err(),
        SyncError::ConflictRequiresFetch { server_seq: 1 }
    );

    // Alice revokes Bob (epoch 2).
    let members_e2 = vec![MemberEntry::from_identities(
        &alice_root,
        &alice_dev,
        Role::Admin,
    )];
    let (e2, vcs2, soc2) = rotate_epoch(
        &e1,
        &[vcs0, vcs1.clone()],
        &[soc0, soc1.clone()],
        members_e2,
        RepoPolicy::default(),
        &alice_root.signing,
        alice_root.pubkey_hash(),
        &[],
    )
    .unwrap();
    alice.push_epoch(1, &e2).await.expect("revoke bob epoch 2");

    // Bob's already-open WS should close after eviction (and must not receive post-eviction events).
    let closed_or_epoch = tokio::time::timeout(Duration::from_secs(3), bob_rx.recv()).await;
    assert!(
        matches!(closed_or_epoch, Ok(None)),
        "expected evicted member WS stream to close, got {closed_or_epoch:?}"
    );

    // Bob tries push_manifest_cas, push_social_event, reads, and WS subscribe -> Forbidden.
    let m2_bob = create_signed_manifest(
        repo_id,
        &vcs2,
        2,
        Some(m1_alice.state_hash()),
        &ManifestPayload {
            repo_name: "evil".into(),
            refs: BTreeMap::new(),
            pack_manifest: vec![],
        },
        &bob_root.signing,
        bob_root.pubkey_hash(),
    )
    .unwrap();
    assert_eq!(
        bob.push_manifest_cas(1, &m2_bob).await.unwrap_err(),
        SyncError::Forbidden
    );

    let s2_bob = create_signed_event(
        repo_id,
        &soc2,
        2,
        Some(s1_alice.event_hash()),
        &SocialEventPayload {
            author_display_hint: "bob".into(),
            created_at_unix: 1_766_580_010,
            kind: SocialEventKind::ChatNote {
                message: "should fail".into(),
                mentions: vec![],
            },
        },
        &bob_root.signing,
        bob_root.pubkey_hash(),
    )
    .unwrap();
    assert_eq!(
        bob.push_social_event(1, &s2_bob).await.unwrap_err(),
        SyncError::Forbidden
    );
    assert_eq!(
        bob.fetch_latest_manifest(repo_id).await.unwrap_err(),
        SyncError::Forbidden
    );
    assert_eq!(
        bob.subscribe_repo_signals(repo_id).await.unwrap_err(),
        SyncError::Forbidden
    );

    // Even an active Admin cannot push post-revocation manifest or social event under stale epoch 1.
    let stale_m2_alice = create_signed_manifest(
        repo_id,
        &vcs1,
        2,
        Some(m1_alice.state_hash()),
        &ManifestPayload {
            repo_name: "secret-app".into(),
            refs: BTreeMap::from([("refs/heads/main".into(), "d".repeat(40))]),
            pack_manifest: vec![],
        },
        &alice_root.signing,
        alice_root.pubkey_hash(),
    )
    .unwrap();
    assert_eq!(
        alice
            .push_manifest_cas(1, &stale_m2_alice)
            .await
            .unwrap_err(),
        SyncError::ConflictRequiresFetch { server_seq: 1 }
    );

    let stale_s2_alice = create_signed_event(
        repo_id,
        &soc1,
        2,
        Some(s1_alice.event_hash()),
        &SocialEventPayload {
            author_display_hint: "alice".into(),
            created_at_unix: 1_766_580_015,
            kind: SocialEventKind::ChatNote {
                message: "stale epoch ping".into(),
                mentions: vec![],
            },
        },
        &alice_root.signing,
        alice_root.pubkey_hash(),
    )
    .unwrap();
    assert_eq!(
        alice
            .push_social_event(1, &stale_s2_alice)
            .await
            .unwrap_err(),
        SyncError::ConflictRequiresFetch { server_seq: 1 }
    );

    // Alice can still push cleanly under current epoch 2 after Bob's revocation.
    let m2_alice = create_signed_manifest(
        repo_id,
        &vcs2,
        2,
        Some(m1_alice.state_hash()),
        &ManifestPayload {
            repo_name: "secret-app".into(),
            refs: BTreeMap::from([("refs/heads/main".into(), "c".repeat(40))]),
            pack_manifest: vec![],
        },
        &alice_root.signing,
        alice_root.pubkey_hash(),
    )
    .unwrap();
    alice
        .push_manifest_cas(1, &m2_alice)
        .await
        .expect("alice manifest seq=2");
    assert_eq!(
        alice.fetch_latest_manifest(repo_id).await.unwrap(),
        Some(m2_alice)
    );

    let s2_alice = create_signed_event(
        repo_id,
        &soc2,
        2,
        Some(s1_alice.event_hash()),
        &SocialEventPayload {
            author_display_hint: "alice".into(),
            created_at_unix: 1_766_580_020,
            kind: SocialEventKind::ChatNote {
                message: "epoch 2 ping".into(),
                mentions: vec![],
            },
        },
        &alice_root.signing,
        alice_root.pubkey_hash(),
    )
    .unwrap();
    alice
        .push_social_event(1, &s2_alice)
        .await
        .expect("alice social seq=2");

    handle.abort();
}

#[tokio::test]
async fn server_enforces_invite_code_single_use_challenge_roles_and_impersonation_checks() {
    let invite = "ng-invite-secret-2026";
    let (addr, _tmp, handle) = spawn_server(Some(invite.into())).await;
    let base_url = format!("http://{addr}");

    let alice_root = UserRootIdentity::generate();
    let alice_dev = DeviceIdentity::generate();
    let bob_root = UserRootIdentity::generate();
    let bob_dev = DeviceIdentity::generate();
    let carol_root = UserRootIdentity::generate();
    let carol_dev = DeviceIdentity::generate();
    let dave_root = UserRootIdentity::generate();
    let dave_dev = DeviceIdentity::generate();
    let mallory_root = UserRootIdentity::generate();

    // Invite code required.
    let anon = HttpWsTransport::new(&base_url);
    assert_eq!(
        anon.register_identity(
            alice_root.pubkey_hash(),
            alice_root.signing.verifying_key(),
            None
        )
        .await
        .unwrap_err(),
        SyncError::Forbidden
    );
    assert_eq!(
        anon.register_identity(
            alice_root.pubkey_hash(),
            alice_root.signing.verifying_key(),
            Some("wrong-code")
        )
        .await
        .unwrap_err(),
        SyncError::Forbidden
    );

    let alice = register_and_auth(&base_url, &alice_root, Some(invite)).await;
    let bob = register_and_auth(&base_url, &bob_root, Some(invite)).await;
    let carol = register_and_auth(&base_url, &carol_root, Some(invite)).await;

    // Re-registering an existing pubkey_hash with a different verifying key must fail.
    assert_eq!(
        anon.register_identity(
            alice_root.pubkey_hash(),
            mallory_root.signing.verifying_key(),
            Some(invite)
        )
        .await
        .unwrap_err(),
        SyncError::Forbidden
    );

    // Pre-registration pubkey_hash squatting defense: Mallory registers Dave's hash with Mallory's key.
    let mallory = HttpWsTransport::new(&base_url);
    mallory
        .register_identity(
            dave_root.pubkey_hash(),
            mallory_root.signing.verifying_key(),
            Some(invite),
        )
        .await
        .unwrap();
    mallory
        .authenticate(dave_root.pubkey_hash(), &mallory_root.signing)
        .await
        .unwrap();
    let dave_repo_id = Uuid::new_v4();
    let (dave_e0, _, _) =
        create_initial_epoch(dave_repo_id, &dave_root, &dave_dev, RepoPolicy::default()).unwrap();
    assert_eq!(
        mallory.create_repo(&dave_e0).await.unwrap_err(),
        SyncError::Forbidden
    );

    // Single-use auth challenge replay must fail with 401.
    let (st, body) = raw_post_json(
        addr,
        ROUTE_AUTH_CHALLENGE,
        None,
        &serde_json::to_string(&ChallengeRequest {
            pubkey_hash: alice_root.pubkey_hash(),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st, 200);
    let ch: ChallengeResponse = serde_json::from_str(&body).unwrap();
    let msg = auth_challenge_message(ch.challenge_id, &ch.nonce, &alice_root.pubkey_hash());
    let sig = alice_root.signing.sign(AUTH_CHALLENGE_SIG_DOMAIN, &msg);
    let verify_body = serde_json::to_string(&VerifyRequest {
        challenge_id: ch.challenge_id,
        pubkey_hash: alice_root.pubkey_hash(),
        signature: sig,
    })
    .unwrap();
    let (st1, _) = raw_post_json(addr, ROUTE_AUTH_VERIFY, None, &verify_body).await;
    assert_eq!(st1, 200);
    let (st2, _) = raw_post_json(addr, ROUTE_AUTH_VERIFY, None, &verify_body).await;
    assert_eq!(st2, 401);

    // Create repo with Alice (Admin), Bob (Member), Carol (ReadOnly).
    let repo_id = Uuid::new_v4();
    let (e0, vcs0, soc0) =
        create_initial_epoch(repo_id, &alice_root, &alice_dev, RepoPolicy::default()).unwrap();

    // Tampered EpochBundle signature on create_repo rejected.
    let mut bad_e0 = e0.clone();
    bad_e0.signature.mldsa_sig[0] ^= 0xFF;
    assert!(alice.create_repo(&bad_e0).await.is_err());

    alice.create_repo(&e0).await.expect("alice create_repo");
    let members_e1 = vec![
        MemberEntry::from_identities(&alice_root, &alice_dev, Role::Admin),
        MemberEntry::from_identities(&bob_root, &bob_dev, Role::Member),
        MemberEntry::from_identities(&carol_root, &carol_dev, Role::ReadOnly),
    ];
    let (e1, vcs1, soc1) = rotate_epoch(
        &e0,
        std::slice::from_ref(&vcs0),
        std::slice::from_ref(&soc0),
        members_e1.clone(),
        RepoPolicy::default(),
        &alice_root.signing,
        alice_root.pubkey_hash(),
        &[],
    )
    .unwrap();
    alice.push_epoch(0, &e1).await.expect("push epoch 1");

    // Member (Bob) cannot push_epoch (Admin only), even with a valid Admin-signed bundle.
    let (e2_by_alice, _, _) = rotate_epoch(
        &e1,
        &[vcs0.clone(), vcs1.clone()],
        &[soc0.clone(), soc1.clone()],
        members_e1,
        RepoPolicy::default(),
        &alice_root.signing,
        alice_root.pubkey_hash(),
        &[],
    )
    .unwrap();
    assert_eq!(
        bob.push_epoch(1, &e2_by_alice).await.unwrap_err(),
        SyncError::Forbidden
    );
    // Epoch CAS conflict on stale expected_epoch.
    assert_eq!(
        alice.push_epoch(0, &e2_by_alice).await.unwrap_err(),
        SyncError::ConflictRequiresFetch { server_seq: 1 }
    );

    // Impersonation: Bob cannot push manifest or social event claiming Alice's author_pubkey_hash.
    let forged_m_author = create_signed_manifest(
        repo_id,
        &vcs1,
        1,
        None,
        &ManifestPayload {
            repo_name: "spoof".into(),
            refs: BTreeMap::new(),
            pack_manifest: vec![],
        },
        &alice_root.signing,
        alice_root.pubkey_hash(),
    )
    .unwrap();
    assert_eq!(
        bob.push_manifest_cas(0, &forged_m_author)
            .await
            .unwrap_err(),
        SyncError::Forbidden
    );

    let forged_s_author = create_signed_event(
        repo_id,
        &soc1,
        1,
        None,
        &SocialEventPayload {
            author_display_hint: "alice".into(),
            created_at_unix: 1_766_580_000,
            kind: SocialEventKind::ChatNote {
                message: "impersonated".into(),
                mentions: vec![],
            },
        },
        &alice_root.signing,
        alice_root.pubkey_hash(),
    )
    .unwrap();
    assert_eq!(
        bob.push_social_event(0, &forged_s_author)
            .await
            .unwrap_err(),
        SyncError::Forbidden
    );

    // URL repo_id != body repo_id must be rejected with 400 Bad Request.
    let bob_token = bob
        .authenticate(bob_root.pubkey_hash(), &bob_root.signing)
        .await
        .unwrap();
    let other_repo_id = Uuid::new_v4();
    let m_mismatch = create_signed_manifest(
        other_repo_id,
        &vcs1,
        1,
        None,
        &ManifestPayload {
            repo_name: "mismatch".into(),
            refs: BTreeMap::new(),
            pack_manifest: vec![],
        },
        &bob_root.signing,
        bob_root.pubkey_hash(),
    )
    .unwrap();
    let (st_m, _) = raw_post_json(
        addr,
        &repo_manifest_path(repo_id),
        Some(&bob_token),
        &serde_json::to_string(&PushManifestRequest {
            expected_seq: 0,
            manifest: m_mismatch,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st_m, 400);

    let s_mismatch = create_signed_event(
        other_repo_id,
        &soc1,
        1,
        None,
        &SocialEventPayload {
            author_display_hint: "bob".into(),
            created_at_unix: 1_766_580_000,
            kind: SocialEventKind::ChatNote {
                message: "mismatch".into(),
                mentions: vec![],
            },
        },
        &bob_root.signing,
        bob_root.pubkey_hash(),
    )
    .unwrap();
    let (st_s, _) = raw_post_json(
        addr,
        &repo_social_path(repo_id),
        Some(&bob_token),
        &serde_json::to_string(&PushSocialRequest {
            expected_seq: 0,
            event: s_mismatch,
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st_s, 400);

    // Tampered manifest & social signatures rejected by server.
    let mut bad_m = create_signed_manifest(
        repo_id,
        &vcs1,
        1,
        None,
        &ManifestPayload {
            repo_name: "ok".into(),
            refs: BTreeMap::new(),
            pack_manifest: vec![],
        },
        &bob_root.signing,
        bob_root.pubkey_hash(),
    )
    .unwrap();
    bad_m.signature.ed25519_sig[0] ^= 0x01;
    assert!(bob.push_manifest_cas(0, &bad_m).await.is_err());

    let mut bad_s = create_signed_event(
        repo_id,
        &soc1,
        1,
        None,
        &SocialEventPayload {
            author_display_hint: "bob".into(),
            created_at_unix: 1_766_580_000,
            kind: SocialEventKind::ChatNote {
                message: "ok".into(),
                mentions: vec![],
            },
        },
        &bob_root.signing,
        bob_root.pubkey_hash(),
    )
    .unwrap();
    bad_s.signature.mldsa_sig[0] ^= 0x01;
    assert!(bob.push_social_event(0, &bad_s).await.is_err());

    // ReadOnly (Carol): allowed on reads & WS, rejected (Forbidden) on all writes.
    let (_, chunks) = split_and_encrypt_pack(repo_id, &vcs1, b"read-only-test").unwrap();
    let valid_m1 = create_signed_manifest(
        repo_id,
        &vcs1,
        1,
        None,
        &ManifestPayload {
            repo_name: "ok".into(),
            refs: BTreeMap::new(),
            pack_manifest: vec![],
        },
        &carol_root.signing,
        carol_root.pubkey_hash(),
    )
    .unwrap();
    let valid_s1 = create_signed_event(
        repo_id,
        &soc1,
        1,
        None,
        &SocialEventPayload {
            author_display_hint: "carol".into(),
            created_at_unix: 1_766_580_000,
            kind: SocialEventKind::ChatNote {
                message: "nope".into(),
                mentions: vec![],
            },
        },
        &carol_root.signing,
        carol_root.pubkey_hash(),
    )
    .unwrap();
    let label_env = seal_envelope(
        &vcs1.manifest_enc_key(),
        AadContext {
            protocol_version: PROTOCOL_VERSION,
            repo_id,
            epoch: 1,
            object_type: ObjectType::RepoManifest,
        },
        b"v1.0",
    )
    .unwrap();

    assert_eq!(
        carol.upload_blobs(repo_id, &chunks).await.unwrap_err(),
        SyncError::Forbidden
    );
    assert_eq!(
        carol.push_manifest_cas(0, &valid_m1).await.unwrap_err(),
        SyncError::Forbidden
    );
    assert_eq!(
        carol.push_social_event(0, &valid_s1).await.unwrap_err(),
        SyncError::Forbidden
    );
    assert_eq!(
        carol
            .create_snapshot(repo_id, 1, &label_env)
            .await
            .unwrap_err(),
        SyncError::Forbidden
    );
    // URL repo_id != body repo_id must be rejected with 400 Bad Request on epochs too.
    let alice_token = alice
        .authenticate(alice_root.pubkey_hash(), &alice_root.signing)
        .await
        .unwrap();
    let (st_e, _) = raw_post_json(
        addr,
        &repo_epochs_path(other_repo_id),
        Some(&alice_token),
        &serde_json::to_string(&PushEpochRequest {
            expected_epoch: 1,
            next_epoch: e2_by_alice.clone(),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(st_e, 400);

    // Wrong Content-Type on blob upload must be rejected with 415 Unsupported Media Type.
    let (st_blob_ct, _) =
        raw_post_json(addr, &repo_blobs_path(repo_id), Some(&alice_token), "{}").await;
    assert_eq!(st_blob_ct, 415);

    assert_eq!(
        carol.push_epoch(1, &e2_by_alice).await.unwrap_err(),
        SyncError::Forbidden
    );

    assert_eq!(carol.fetch_epochs(repo_id, 0).await.unwrap().len(), 2);
    assert_eq!(carol.fetch_epochs(repo_id, 1).await.unwrap().len(), 1);
    assert_eq!(carol.fetch_latest_manifest(repo_id).await.unwrap(), None);
    assert!(carol
        .fetch_social_events(repo_id, 0)
        .await
        .unwrap()
        .is_empty());
    assert!(carol.list_snapshots(repo_id).await.unwrap().is_empty());
    let _rx = carol
        .subscribe_repo_signals(repo_id)
        .await
        .expect("readonly ws allowed");

    handle.abort();
}

#[tokio::test]
async fn server_blob_roundtrip_cross_repo_isolation_snapshots_and_ws() {
    let (addr, _tmp, handle) = spawn_server(None).await;
    let base_url = format!("http://{addr}");

    let alice_root = UserRootIdentity::generate();
    let alice_dev = DeviceIdentity::generate();
    let alice = register_and_auth(&base_url, &alice_root, None).await;

    let repo_a = Uuid::new_v4();
    let repo_b = Uuid::new_v4();
    let (ea0, vcs_a0, soc_a0) =
        create_initial_epoch(repo_a, &alice_root, &alice_dev, RepoPolicy::default()).unwrap();
    let (eb0, _vcs_b0, _soc_b0) =
        create_initial_epoch(repo_b, &alice_root, &alice_dev, RepoPolicy::default()).unwrap();
    alice.create_repo(&ea0).await.unwrap();
    alice.create_repo(&eb0).await.unwrap();

    // Unauthenticated WS upgrade returns Unauthorized (401).
    let unauth = HttpWsTransport::new(&base_url);
    assert_eq!(
        unauth.subscribe_repo_signals(repo_a).await.unwrap_err(),
        SyncError::Unauthorized
    );

    // Multi-chunk (> 1 MiB) encrypted blob upload/download round-trip.
    let mut raw_pack = vec![0xABu8; MAX_CHUNK_BYTES];
    raw_pack.extend(vec![0xCDu8; 4096]);
    let (ids, chunks) = split_and_encrypt_pack(repo_a, &vcs_a0, &raw_pack).unwrap();
    assert_eq!(chunks.len(), 2);

    alice
        .upload_blobs(repo_a, &chunks)
        .await
        .expect("upload blobs");
    // Idempotent re-upload succeeds.
    alice
        .upload_blobs(repo_a, &chunks)
        .await
        .expect("idempotent re-upload");

    let downloaded = alice
        .download_blobs(repo_a, &ids)
        .await
        .expect("download blobs");
    assert_eq!(downloaded, chunks);

    // Duplicate blob_ids in download request must be deduplicated while preserving first-seen order.
    let dup_ids = vec![ids[0], ids[0], ids[1], ids[0], ids[1]];
    let deduped = alice
        .download_blobs(repo_a, &dup_ids)
        .await
        .expect("deduped download blobs");
    assert_eq!(deduped, chunks);

    // Aggregate download response > 32 MiB must be rejected cleanly with 400 Bad Request.
    let mut big_ids = Vec::with_capacity(33);
    let mut big_chunks = Vec::with_capacity(33);
    for i in 0u8..33 {
        let mut block = vec![i; MAX_CHUNK_BYTES];
        block[0] = i;
        let (c_ids, c_chunks) = split_and_encrypt_pack(repo_a, &vcs_a0, &block).unwrap();
        big_ids.extend(c_ids);
        big_chunks.extend(c_chunks);
    }
    alice
        .upload_blobs(repo_a, &big_chunks[..17])
        .await
        .expect("upload first 17 MiB");
    alice
        .upload_blobs(repo_a, &big_chunks[17..])
        .await
        .expect("upload next 16 MiB");
    assert!(matches!(
        alice.download_blobs(repo_a, &big_ids).await.unwrap_err(),
        SyncError::Protocol(msg) if msg.contains("400")
    ));

    let key_map: HashMap<u64, VcsEpochKey> = HashMap::from([(0, vcs_a0.clone())]);
    let chunk_map = downloaded.into_iter().map(|c| (c.blob_id, c)).collect();
    let recovered = decrypt_and_join_pack(repo_a, &key_map, &ids, &chunk_map).unwrap();
    assert_eq!(recovered, raw_pack);

    // Cross-repo isolation: repo_b must NOT return repo_a's blobs.
    let leaked = alice.download_blobs(repo_b, &ids).await.unwrap();
    assert!(leaked.is_empty());

    // Subscribe WS and verify ManifestUpdated, SocialEventAppended, and SnapshotCreated.
    let mut rx = alice.subscribe_repo_signals(repo_a).await.unwrap();

    let m1 = create_signed_manifest(
        repo_a,
        &vcs_a0,
        1,
        None,
        &ManifestPayload {
            repo_name: "vault".into(),
            refs: BTreeMap::new(),
            pack_manifest: vec![],
        },
        &alice_root.signing,
        alice_root.pubkey_hash(),
    )
    .unwrap();
    alice.push_manifest_cas(0, &m1).await.unwrap();
    let sig_m = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sig_m.kind, SignalKind::ManifestUpdated);
    assert_eq!(sig_m.seq, 1);

    let s1 = create_signed_event(
        repo_a,
        &soc_a0,
        1,
        None,
        &SocialEventPayload {
            author_display_hint: "alice".into(),
            created_at_unix: 1_766_580_100,
            kind: SocialEventKind::ChatNote {
                message: "event 1".into(),
                mentions: vec![],
            },
        },
        &alice_root.signing,
        alice_root.pubkey_hash(),
    )
    .unwrap();
    let s2 = create_signed_event(
        repo_a,
        &soc_a0,
        2,
        Some(s1.event_hash()),
        &SocialEventPayload {
            author_display_hint: "alice".into(),
            created_at_unix: 1_766_580_101,
            kind: SocialEventKind::ChatNote {
                message: "event 2".into(),
                mentions: vec![],
            },
        },
        &alice_root.signing,
        alice_root.pubkey_hash(),
    )
    .unwrap();
    alice.push_social_event(0, &s1).await.unwrap();
    let sig_s1 = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sig_s1.kind, SignalKind::SocialEventAppended);
    assert_eq!(sig_s1.seq, 1);
    alice.push_social_event(1, &s2).await.unwrap();
    let sig_s2 = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sig_s2.kind, SignalKind::SocialEventAppended);
    assert_eq!(sig_s2.seq, 2);

    assert_eq!(
        alice.fetch_social_events(repo_a, 0).await.unwrap(),
        vec![s1, s2.clone()]
    );
    assert_eq!(
        alice.fetch_social_events(repo_a, 1).await.unwrap(),
        vec![s2]
    );

    // Immutable snapshots.
    let label_env = seal_envelope(
        &vcs_a0.manifest_enc_key(),
        AadContext {
            protocol_version: PROTOCOL_VERSION,
            repo_id: repo_a,
            epoch: 0,
            object_type: ObjectType::RepoManifest,
        },
        b"release-tag-encrypted",
    )
    .unwrap();
    assert_eq!(
        alice
            .create_snapshot(repo_a, 999, &label_env)
            .await
            .unwrap_err(),
        SyncError::NotFound
    );
    let snap = alice
        .create_snapshot(repo_a, 1, &label_env)
        .await
        .expect("create snapshot");
    assert_eq!(snap.repo_id, repo_a);
    assert_eq!(snap.manifest_seq, 1);
    assert_eq!(snap.label_encrypted, label_env);

    let sig_snap = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sig_snap.kind, SignalKind::SnapshotCreated);
    assert_eq!(sig_snap.seq, 1);

    let snaps = alice.list_snapshots(repo_a).await.unwrap();
    assert_eq!(snaps, vec![snap]);

    handle.abort();
}

#[tokio::test]
async fn server_supports_in_memory_sqlite() {
    let tmp = TempDir::new().unwrap();
    let config = ServerConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        db_url: "sqlite::memory:".into(),
        blob_dir: tmp.path().join("blobs"),
        registration_invite_code: None,
    };
    let router = build_router(config).await.expect("build_router in-memory");
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });

    let alice_root = UserRootIdentity::generate();
    let alice_dev = DeviceIdentity::generate();
    let alice = register_and_auth(&format!("http://{addr}"), &alice_root, None).await;
    let repo_id = Uuid::new_v4();
    let (e0, vcs0, _) =
        create_initial_epoch(repo_id, &alice_root, &alice_dev, RepoPolicy::default()).unwrap();
    alice.create_repo(&e0).await.unwrap();
    assert_eq!(
        alice.fetch_epochs(repo_id, 0).await.unwrap(),
        vec![e0.clone()]
    );

    // Passing manifest_seq = u64::MAX must return 400 Bad Request without detaching or wiping
    // the sole sqlite::memory: connection.
    let label_env = seal_envelope(
        &vcs0.manifest_enc_key(),
        AadContext {
            protocol_version: PROTOCOL_VERSION,
            repo_id,
            epoch: 0,
            object_type: ObjectType::RepoManifest,
        },
        b"overflow-check",
    )
    .unwrap();
    assert!(matches!(
        alice
            .create_snapshot(repo_id, u64::MAX, &label_env)
            .await
            .unwrap_err(),
        SyncError::Protocol(msg) if msg.contains("400")
    ));
    assert_eq!(alice.fetch_epochs(repo_id, 0).await.unwrap(), vec![e0]);
    assert!(alice.list_snapshots(repo_id).await.unwrap().is_empty());

    handle.abort();
}

#[tokio::test]
async fn register_rejects_invalid_ed25519_and_mldsa_verifying_keys() {
    let (addr, _tmp, handle) = spawn_server(None).await;
    let base_url = format!("http://{addr}");
    let anon = HttpWsTransport::new(&base_url);
    let valid_root = UserRootIdentity::generate();

    // Wrong ML-DSA-65 verifying key length must return 400 Bad Request.
    let mut bad_mldsa = valid_root.signing.verifying_key().clone();
    bad_mldsa.mldsa_vk = vec![0x42u8; 32];
    assert!(matches!(
        anon.register_identity([0x11; 32], &bad_mldsa, None)
            .await
            .unwrap_err(),
        SyncError::Protocol(msg) if msg.contains("400")
    ));

    // Invalid (non-canonical / non-curve) Ed25519 point with valid ML-DSA-65 key length must return 400.
    let mut bad_ed = valid_root.signing.verifying_key().clone();
    // y = 2^255 - 18 (>= p = 2^255 - 19) is non-canonical in Curve25519/Ed25519.
    let mut non_canonical = [0xFFu8; 32];
    non_canonical[0] = 0xEE;
    non_canonical[31] = 0x7F;
    bad_ed.ed25519_vk = non_canonical;
    assert!(matches!(
        anon.register_identity([0x22; 32], &bad_ed, None)
            .await
            .unwrap_err(),
        SyncError::Protocol(msg) if msg.contains("400")
    ));

    handle.abort();
}
