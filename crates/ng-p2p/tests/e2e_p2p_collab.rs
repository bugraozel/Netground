use ng_core::{
    init_identity_local, load_repo_state, save_repo_state, AllowAllGate, LocalStore, MemoryVault,
    RepoSyncMode, SecretVault,
};
use ng_crypto::*;
use ng_p2p::*;
use ng_social::SocialEventKind;
use ng_vcs::create_worktree_commit;
use std::{fs, path::Path, sync::Arc};
async fn user(dir: &Path) -> P2pResult<P2pClient> {
    let v: Arc<dyn SecretVault> = Arc::new(MemoryVault::new());
    init_identity_local(&v, dir)?;
    let store = P2pRepoStore::open(dir, PinningPolicy::open_with_quota()).await?;
    let node = P2pNode::start(P2pNodeConfig::loopback(), store).await?;
    P2pClient::new(node, dir, v, Arc::new(AllowAllGate))
}
fn commit(p: &Path, text: &str) {
    fs::write(p.join("readme"), text).unwrap();
    create_worktree_commit(p, text, "user", "u@example.com", None).unwrap();
}

#[tokio::test]
async fn empty_project_name_survives_join_and_repairs_existing_copy() -> P2pResult<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let admin = user(&root.join("admin")).await?;
    let member_state_dir = root.join("member");
    let member = user(&member_state_dir).await?;
    let source = root.join("source");
    let joined = root.join("joined");
    let name = "Atlas Ortak Çalışma";
    let id = admin
        .init_repo(&source, name, RepoPolicy::default(), None)
        .await?;
    fs::write(source.join("local-draft.txt"), "unpublished")?;
    admin
        .invite_member(&source, &member.identity, Role::Member)
        .await?;
    let ticket = admin.node.ticket(Some(id)).await?;
    assert_eq!(member.clone_repo(&joined, &ticket).await?, id);
    let registry = LocalStore::new(&member_state_dir);
    let state = load_repo_state(&joined)?;
    assert_eq!(state.repo_name, name);
    assert!(member.materialize_local(&joined).await?.is_empty());
    assert!(!joined.join("local-draft.txt").exists());
    assert_eq!(
        state
            .current_epoch()?
            .member_role(&member.identity.pubkey_hash()),
        Some(Role::Member)
    );
    let mut entry = registry.list_repos()?.remove(0);
    assert_eq!(entry.repo_name, name);
    let mut state = state;
    state.repo_name = "Üyenin yazdığı ad".into();
    save_repo_state(&joined, &state)?;
    member.push(&joined, None).await?;
    let original = load_repo_state(&joined)?;
    let mut state = original.clone();
    state.repo_name = id.to_string();
    entry.repo_name = id.to_string();
    save_repo_state(&joined, &state)?;
    registry.register_repo(entry.clone())?;

    assert!(member.fetch(&joined, &ticket).await?.is_empty());
    let repaired = load_repo_state(&joined)?;
    assert_eq!(repaired.repo_name, name);
    assert_eq!(repaired.repo_id, original.repo_id);
    assert_eq!(repaired.epochs, original.epochs);
    assert_eq!(repaired.latest_manifest, original.latest_manifest);
    assert_eq!(registry.list_repos()?[0].repo_name, name);
    let mut named_copy = repaired;
    named_copy.repo_name = "Mevcut yerel ad".into();
    entry.repo_name = named_copy.repo_name.clone();
    save_repo_state(&joined, &named_copy)?;
    registry.register_repo(entry)?;
    member.materialize_local(&joined).await?;
    assert_eq!(load_repo_state(&joined)?.repo_name, named_copy.repo_name);
    assert_eq!(registry.list_repos()?[0].repo_name, named_copy.repo_name);
    assert_eq!(load_repo_state(&source)?.repo_name, name);
    member.node.shutdown().await?;
    admin.node.shutdown().await?;
    Ok(())
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn collab() -> P2pResult<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let alice = user(&root.join("a")).await?;
    let bob = user(&root.join("b")).await?;
    let mallory = user(&root.join("m")).await?;
    let a = root.join("alice");
    let b = root.join("bob");
    let m = root.join("mallory");
    let id = alice
        .init_repo(&a, "demo", RepoPolicy::default(), None)
        .await?;
    commit(&a, "first");
    alice.push(&a, None).await?;
    alice.invite_member(&a, &bob.identity, Role::Member).await?;
    alice
        .invite_member(&a, &mallory.identity, Role::Member)
        .await?;
    let t = alice.node.ticket(Some(id)).await?;
    let mut bad = t.clone();
    bad.epoch0_hash = Some([9; 32]);
    assert!(bob.clone_repo(&b, &bad).await.is_err());
    assert!(!b.exists());
    assert_eq!(bob.node.store().count(id).await?, 0);
    bob.clone_repo(&b, &t).await?;
    mallory.clone_repo(&m, &t).await?;
    assert_eq!(load_repo_state(&b)?.sync_mode, RepoSyncMode::P2p);
    assert_eq!(fs::read_to_string(b.join("readme"))?, "first");
    commit(&b, "bob offline");
    commit(&a, "alice offline");
    alice.push(&a, None).await?;
    alice
        .revoke_member(&a, mallory.identity.pubkey_hash())
        .await?;
    let stale = mallory.node.store().record(id, 1).await?;
    assert!(matches!(
        mallory.node.push_record(&t, stale).await,
        Err(P2pError::StaleEpoch { latest_epoch: 3 })
    ));
    assert!(mallory.push(&m, Some(&t)).await.is_err());
    bob.push(&b, Some(&t)).await?;
    assert_eq!(load_repo_state(&b)?.current_epoch()?.epoch, 3);
    bob.send_social_event(
        &b,
        SocialEventKind::ChatNote {
            message: "offline".into(),
            mentions: vec![],
        },
        None,
    )
    .await?;
    let previous = bob.read_verified_feed(&b).await?;
    LocalStore::new(root.join("b")).save_member_profile_draft(
        id,
        &bob.stream().author_pubkey_hash,
        "Bob QA",
        "bob_qa",
    )?;
    bob.send_social_event(
        &b,
        SocialEventKind::ChatNote {
            message: "knk güncelledim".into(),
            mentions: vec![],
        },
        Some(&t),
    )
    .await?;
    assert!(
        matches!(&alice.read_feed(&a).await?[1].kind,SocialEventKind::ChatNote{message,..} if message=="knk güncelledim")
    );
    let feed = alice.read_verified_feed(&a).await?;
    assert_eq!(feed[0].event_hash, previous[0].event_hash);
    assert_eq!(feed[0].payload.author_display_hint, "");
    assert_eq!(feed[1].payload.author_display_hint, "Bob QA");
    assert_eq!(feed[1].author_pubkey_hash, bob.stream().author_pubkey_hash);
    let bt = bob.node.ticket(Some(id)).await?;
    let refs = alice.fetch(&a, &bt).await?;
    let remote = refs
        .keys()
        .find(|k| k.starts_with(&bob.stream().remote_prefix()))
        .unwrap();
    assert!(alice.pull(&a, &bt, remote).await.is_err());
    assert_eq!(fs::read_to_string(a.join("readme"))?, "alice offline");
    for c in [alice, bob, mallory] {
        c.node.shutdown().await?;
    }
    Ok(())
}

#[tokio::test]
async fn fresh_baseline_before_first_commit() -> P2pResult<()> {
    let d = tempfile::tempdir()?;
    let client = user(&d.path().join("state")).await?;
    let path = d.path().join("repo");
    client
        .init_repo(&path, "demo", RepoPolicy::default(), None)
        .await?;
    client
        .update_repo_policy(
            &path,
            RepoPolicy {
                code_history: CodeHistoryPolicy::FreshBaseline,
                ..Default::default()
            },
        )
        .await?;
    commit(&path, "first");
    client.push(&path, None).await?;
    client.node.shutdown().await
}

#[tokio::test]
async fn cumulative_device_packs_and_admin_default() -> P2pResult<()> {
    let d = tempfile::tempdir()?;
    let alice = user(&d.path().join("a")).await?;
    let bob = user(&d.path().join("b")).await?;
    let p = d.path().join("a-repo");
    let id = alice
        .init_repo(&p, "demo", RepoPolicy::default(), None)
        .await?;
    commit(&p, "one");
    alice.push(&p, None).await?;
    commit(&p, "two");
    alice.push(&p, None).await?;
    let s = load_repo_state(&p)?;
    assert!(!s.known_oids.is_empty());
    assert_eq!(s.latest_manifest.unwrap().seq, 2);
    alice.invite_member(&p, &bob.identity, Role::Member).await?;
    let b = d.path().join("b-repo");
    let ticket = alice.node.ticket(Some(id)).await?;
    bob.clone_repo(&b, &ticket).await?;
    assert_eq!(fs::read_to_string(b.join("readme"))?, "two");
    alice.node.shutdown().await?;
    bob.node.shutdown().await
}

#[tokio::test]
async fn reset_hides_history_and_keeps_pre_reset_worktree_intact() -> P2pResult<()> {
    let d = tempfile::tempdir()?;
    let alice = user(&d.path().join("a")).await?;
    let bob = user(&d.path().join("b")).await?;
    let p = d.path().join("a-repo");
    let id = alice
        .init_repo(&p, "demo", RepoPolicy::default(), None)
        .await?;
    commit(&p, "previous");
    let old = ng_vcs::inspect_repo_status(&p)?.head_oid.unwrap();
    commit(&p, "current");
    alice.push(&p, None).await?;
    alice.invite_member(&p, &bob.identity, Role::Member).await?;
    alice
        .update_repo_policy(
            &p,
            RepoPolicy {
                code_history: CodeHistoryPolicy::FreshBaseline,
                ..Default::default()
            },
        )
        .await?;
    let b = d.path().join("b-repo");
    let ticket = alice.node.ticket(Some(id)).await?;
    bob.clone_repo(&b, &ticket).await?;
    assert_eq!(fs::read_to_string(b.join("readme"))?, "current");
    let head = ng_vcs::read_head_branch_ref(&b)?.unwrap();
    assert!(!ng_vcs::commit_is_ancestor(&b, &old, &head)?);
    assert!(!gix::open(&b)
        .unwrap()
        .has_object(gix::ObjectId::from_hex(old.as_bytes()).unwrap()));
    assert!(ng_vcs::commit_is_ancestor(
        &p,
        &old,
        &ng_vcs::read_head_branch_ref(&p)?.unwrap()
    )?);
    alice.node.shutdown().await?;
    bob.node.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn fork_is_quarantined_until_admin_revokes_and_stale_writes_fail() -> P2pResult<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let alice = user(&root.join("a")).await?;
    let vault: Arc<dyn SecretVault> = Arc::new(MemoryVault::new());
    let state = root.join("m");
    init_identity_local(&vault, &state)?;
    let db = P2pRepoStore::open(&state, PinningPolicy::open_with_quota()).await?;
    let node = P2pNode::start(P2pNodeConfig::loopback(), db).await?;
    let mallory = P2pClient::new(node, &state, vault.clone(), Arc::new(AllowAllGate))?;
    let dev = vault.load_device_identity()?.unwrap();
    let a = root.join("alice");
    let m = root.join("mallory");
    let id = alice
        .init_repo(&a, "demo", RepoPolicy::default(), None)
        .await?;
    alice
        .invite_member(&a, &mallory.identity, Role::Member)
        .await?;
    let t = alice.node.ticket(Some(id)).await?;
    mallory.clone_repo(&m, &t).await?;
    let epochs = mallory.node.store().epochs(id).await?;
    let (vcs, social) = ng_core::backup::unwrap_all_epoch_keys_for_kem(&epochs, &dev.kem)?;
    let stream = mallory.stream();
    let message = |text: &str| -> P2pResult<Record> {
        let payload = ng_social::SocialEventPayload {
            author_display_hint: "m".into(),
            created_at_unix: 0,
            kind: SocialEventKind::ChatNote {
                message: text.into(),
                mentions: vec![],
            },
        };
        Ok(Record::Social(P2pSocialEnvelope {
            device_id: dev.device_id,
            event: ng_social::create_signed_event(
                id,
                &social[&1],
                1,
                None,
                &payload,
                &dev.signing,
                stream.author_pubkey_hash,
            )?,
        }))
    };
    mallory.node.push_record(&t, message("one")?).await?;
    assert!(matches!(
        mallory.node.push_record(&t, message("two")?).await,
        Err(P2pError::Equivocation)
    ));
    assert!(alice.node.store().quarantined(id, stream).await?);
    assert!(alice.read_feed(&a).await?.is_empty());
    alice.revoke_member(&a, stream.author_pubkey_hash).await?;
    assert!(!alice.node.store().quarantined(id, stream).await?);
    let chunks = ng_vcs::split_and_encrypt_pack(id, &vcs[&1], b"late")?.1;
    let blobs = Record::Blobs(SignedBlobBatch::sign(id, stream, chunks, &dev.signing)?);
    let manifest = Record::Manifest(P2pManifestEnvelope {
        device_id: dev.device_id,
        manifest: ng_vcs::create_signed_manifest(
            id,
            &vcs[&1],
            1,
            None,
            &ng_vcs::ManifestPayload {
                repo_name: "late".into(),
                refs: Default::default(),
                pack_manifest: vec![],
            },
            &dev.signing,
            stream.author_pubkey_hash,
        )?,
    });
    for late in [message("late")?, blobs, manifest] {
        assert!(matches!(
            mallory.node.push_record(&t, late).await,
            Err(P2pError::StaleEpoch { latest_epoch: 2 })
        ));
    }
    alice.node.shutdown().await?;
    mallory.node.shutdown().await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn grant_social_history_enforces_policy_and_unlocks_history() -> P2pResult<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let alice = user(&root.join("a")).await?;
    let bob = user(&root.join("b")).await?;
    let note = |text: &str| SocialEventKind::ChatNote {
        message: text.into(),
        mentions: vec![],
    };

    // FromJoin rejects grant_social_history=true and keeps pre-invite messages hidden when false.
    let fj_a = root.join("fj_a");
    let fj_b = root.join("fj_b");
    let fj_id = alice
        .init_repo(&fj_a, "from-join", RepoPolicy::default(), None)
        .await?;
    alice
        .send_social_event(&fj_a, note("secret-before-join"), None)
        .await?;
    assert!(alice
        .invite_member_with_options(&fj_a, &bob.identity, Role::Member, true)
        .await
        .is_err());
    alice
        .invite_member_with_options(&fj_a, &bob.identity, Role::Member, false)
        .await?;
    let fj_ticket = alice.node.ticket(Some(fj_id)).await?;
    bob.clone_repo(&fj_b, &fj_ticket).await?;
    assert!(bob.read_feed(&fj_b).await?.is_empty());

    // Full allows grant_social_history=true and Bob decrypts pre-invite messages.
    let full_a = root.join("full_a");
    let full_b = root.join("full_b");
    let full_policy = RepoPolicy {
        social_history: SocialHistoryPolicy::Full,
        ..RepoPolicy::default()
    };
    let full_id = alice.init_repo(&full_a, "full", full_policy, None).await?;
    alice
        .send_social_event(&full_a, note("history-visible"), None)
        .await?;
    alice
        .invite_member_with_options(&full_a, &bob.identity, Role::Member, true)
        .await?;
    let full_ticket = alice.node.ticket(Some(full_id)).await?;
    bob.clone_repo(&full_b, &full_ticket).await?;
    let feed = bob.read_feed(&full_b).await?;
    assert_eq!(feed.len(), 1);
    assert!(matches!(
        &feed[0].kind,
        SocialEventKind::ChatNote { message, .. } if message == "history-visible"
    ));

    alice.node.shutdown().await?;
    bob.node.shutdown().await
}
