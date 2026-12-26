use clap::Parser;
use ng_core::{init_identity_local, AllowAllGate, MemoryVault, SecretVault};
use ng_crypto::{RepoPolicy, Role};
use ng_p2p::*;
use ng_seed::SeedArgs;
use ng_social::SocialEventKind;
use std::{fs, path::Path, sync::Arc};

async fn user(path: &Path, v: Arc<dyn SecretVault>) -> P2pResult<P2pClient> {
    let store = P2pRepoStore::open(path, PinningPolicy::open_with_quota()).await?;
    let node = P2pNode::start(P2pNodeConfig::loopback(), store).await?;
    P2pClient::new(node, path, v, Arc::new(AllowAllGate))
}
fn scan(path: &Path) {
    for f in fs::read_dir(path).unwrap() {
        let p = f.unwrap().path();
        if p.is_dir() {
            scan(&p);
            continue;
        }
        let bytes = fs::read(p).unwrap();
        for text in [
            "private-code-53283",
            "private-chat-78456",
            "private-repo-54768",
        ] {
            assert!(!bytes
                .windows(text.len())
                .any(|part| part == text.as_bytes()));
        }
    }
}
fn args(dir: &Path, options: &[&str]) -> SeedArgs {
    SeedArgs::parse_from(
        ["ng-seed", "--data-dir", dir.to_str().unwrap(), "--no-relay"]
            .into_iter()
            .chain(options.iter().copied()),
    )
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_clone_multi_writer_backup_and_tampering() -> P2pResult<()> {
    let tmp = tempfile::tempdir()?;
    let p = tmp.path();
    let av: Arc<dyn SecretVault> = Arc::new(MemoryVault::new());
    let bv: Arc<dyn SecretVault> = Arc::new(MemoryVault::new());
    let (_, root) = init_identity_local(&av, &p.join("a"))?;
    init_identity_local(&bv, &p.join("b"))?;
    let a = user(&p.join("a"), av.clone()).await?;
    let b = user(&p.join("b"), bv).await?;
    let pa = p.join("alice");
    let pb = p.join("bob");
    let id = a
        .init_repo(&pa, "private-repo-54768", RepoPolicy::default(), None)
        .await?;
    a.invite_member(&pa, &b.identity, Role::Member).await?;
    fs::write(pa.join("file"), "private-code-53283")?;
    ng_vcs::create_worktree_commit(&pa, "first", "a", "a@example.com", None)?;
    a.push(&pa, None).await?;
    let chat = || SocialEventKind::ChatNote {
        message: "private-chat-78456".into(),
        mentions: vec![],
    };
    a.send_social_event(&pa, chat(), None).await?;
    let seed_dir = p.join("seed");
    let mut t = a.node.ticket(Some(id)).await?;
    let pin = format!(
        "{id}:{}",
        blake3::Hash::from(t.epoch0_hash.unwrap()).to_hex()
    );
    let cfg = args(&seed_dir, &["--allow-repo", &pin]);
    let seed = cfg.start_loopback().await?;
    t.addr = seed.ticket(None).await?.addr;
    a.node.push_to_peer(&t).await?;
    a.node.shutdown().await?;
    seed.shutdown().await?;
    drop(seed);
    scan(&seed_dir);
    let seed = cfg.start_loopback().await?;
    assert_eq!(t.addr.id, seed.node_id());
    t.addr = seed.ticket(None).await?.addr;
    b.clone_repo(&pb, &t).await?;
    assert_eq!(fs::read_to_string(pb.join("file"))?, "private-code-53283");
    fs::write(pb.join("other"), "second")?;
    ng_vcs::create_worktree_commit(&pb, "second", "b", "b@example.com", None)?;
    b.push(&pb, Some(&t)).await?;
    b.send_social_event(&pb, chat(), Some(&t)).await?;
    seed.shutdown().await?;
    let out = p.join("history.ngbak");
    b.export_cold_backup_v2(&pb, &out).await?;
    b.node.shutdown().await?;
    let saved = fs::read(&out)?;
    assert!(saved.starts_with(ng_core::backup::COLD_BACKUP_V2_MAGIC));
    let client = user(&p.join("restore"), av).await?;
    let dest = p.join("restored");
    let mut bad = saved.clone();
    let i = bad.len() / 2;
    bad[i] ^= 1;
    fs::write(&out, bad)?;
    assert!(client.restore_cold_backup_v2(&out, &dest).await.is_err());
    assert!(!dest.exists());
    assert_eq!(client.node.store().count(id).await?, 0);
    fs::write(&out, saved)?;
    assert_eq!(client.restore_cold_backup_v2(&out, &dest).await?, id);
    assert_eq!(client.read_feed(&dest).await?.len(), 2);
    assert_eq!(fs::read_to_string(dest.join("file"))?, "private-code-53283");
    let repo = gix::open(&dest).unwrap();
    assert!(
        repo.references()
            .unwrap()
            .remote_branches()
            .unwrap()
            .count()
            >= 2
    );
    assert!(client.restore_cold_backup_v2(&out, &dest).await.is_err());
    client.node.shutdown().await?;
    let kit = ng_crypto::RecoveryKit::seal(&root, "offline-passphrase")?;
    let dest2 = p.join("from-kit");
    restore_cold_backup_v2_with_kit(
        &out,
        &dest2,
        &p.join("clean"),
        &kit,
        "offline-passphrase",
        &AllowAllGate,
    )
    .await?;
    assert_eq!(
        fs::read_to_string(dest2.join("file"))?,
        "private-code-53283"
    );
    Ok(())
}

#[tokio::test]
async fn restore_validates_dest_before_opening_store_and_bounds_write() -> P2pResult<()> {
    let tmp = tempfile::tempdir()?;
    let p = tmp.path();
    let v: Arc<dyn SecretVault> = Arc::new(MemoryVault::new());
    let (_, root) = init_identity_local(&v, &p.join("a"))?;
    let a = user(&p.join("a"), v).await?;
    let repo_dir = p.join("repo");
    let id = a
        .init_repo(&repo_dir, "bounded", RepoPolicy::default(), None)
        .await?;
    let archive_path = p.join("ok.ngbak");
    a.export_cold_backup_v2(&repo_dir, &archive_path).await?;
    let archive = ng_core::backup::ColdBackupArchiveV2::read(&archive_path)?;
    // Bounded write refuses to exceed limit and never writes partial output.
    let too_small = p.join("too_small.ngbak");
    let signing = ng_crypto::DeviceIdentity::generate();
    assert!(archive
        .write_with_limit(&too_small, &signing.signing, 64)
        .is_err());
    assert!(!too_small.exists());
    // Bounded read refuses files exceeding limit and truncated headers.
    assert!(ng_core::backup::ColdBackupArchiveV2::read_with_limit(&archive_path, 64).is_err());
    let tiny = p.join("tiny.ngbak");
    fs::write(&tiny, b"NGBAK")?;
    assert!(ng_core::backup::ColdBackupArchiveV2::read(&tiny).is_err());
    // Restore quota accommodates COLD_BACKUP_V2_LIMIT.
    let PinningPolicy::OpenWithQuota { max_repo_bytes, .. } = PinningPolicy::for_v2_restore()
    else {
        panic!("expected OpenWithQuota");
    };
    assert!(max_repo_bytes >= ng_core::backup::COLD_BACKUP_V2_LIMIT as u64);
    // Reject non-empty directory and regular file before creating p2p.sqlite in state_dir.
    let kit = ng_crypto::RecoveryKit::seal(&root, "pass")?;
    let state_dir = p.join("never-opened");
    let file_dest = p.join("existing-file");
    fs::write(&file_dest, b"keep")?;
    assert!(restore_cold_backup_v2_with_kit(
        &archive_path,
        &file_dest,
        &state_dir,
        &kit,
        "pass",
        &AllowAllGate,
    )
    .await
    .is_err());
    assert!(!state_dir.join("p2p.sqlite").exists());
    let nonempty = p.join("nonempty");
    fs::create_dir_all(&nonempty)?;
    fs::write(nonempty.join("keep"), b"data")?;
    assert!(restore_cold_backup_v2_with_kit(
        &archive_path,
        &nonempty,
        &state_dir,
        &kit,
        "pass",
        &AllowAllGate,
    )
    .await
    .is_err());
    assert!(!state_dir.join("p2p.sqlite").exists());
    assert_eq!(a.node.store().count(id).await?, 1);
    a.node.shutdown().await
}
#[tokio::test]
async fn default_deny_wrong_pin_and_quota() -> P2pResult<()> {
    let d = tempfile::tempdir()?;
    let v: Arc<dyn SecretVault> = Arc::new(MemoryVault::new());
    init_identity_local(&v, d.path())?;
    let a = user(d.path(), v).await?;
    let id = a
        .init_repo(&d.path().join("repo"), "r", RepoPolicy::default(), None)
        .await?;
    let mut t = a.node.ticket(Some(id)).await?;
    let bad = format!("{id}:{}", "00".repeat(32));
    for opts in [
        vec![],
        vec!["--allow-repo", &bad],
        vec!["--policy", "open", "--max-repos", "0"],
    ] {
        let node = args(&d.path().join("seed"), &opts).start_loopback().await?;
        t.addr = node.ticket(None).await?.addr;
        assert!(matches!(
            a.node.push_to_peer(&t).await,
            Err(P2pError::Denied | P2pError::Quota)
        ));
        assert_eq!(node.store().count(id).await?, 0);
        node.shutdown().await?;
    }
    a.node.shutdown().await
}
