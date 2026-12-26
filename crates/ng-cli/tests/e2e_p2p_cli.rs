use clap::Parser;
use ng_cli::{execute_cli, Cli, CliContext, CliError};
use ng_core::{AllowAllGate, MemoryVault};
use std::{path::Path, sync::Arc};

fn context(dir: &Path) -> CliContext {
    CliContext {
        default_data_dir: dir.into(),
        vault: Arc::new(MemoryVault::new()),
        approval_gate: Arc::new(AllowAllGate),
        passphrase_provider: None,
    }
}
async fn call(c: &CliContext, argv: &[&str]) -> Result<String, CliError> {
    let cli = Cli::try_parse_from(
        ["ng", "--p2p-loopback"]
            .into_iter()
            .chain(argv.iter().copied()),
    )
    .unwrap();
    execute_cli(cli, c).await
}
#[tokio::test]
async fn local_commands_do_not_need_http() -> Result<(), CliError> {
    let temp = tempfile::tempdir()?;
    let c = context(&temp.path().join("state"));
    let path = temp.path().join("repo");
    let p = path.to_str().unwrap();
    call(&c, &["identity", "init", "--p2p"]).await?;
    assert!(call(&c, &["identity", "init", "--p2p"]).await.is_err());
    call(&c, &["repo", "init", "demo", "--p2p", "--path", p]).await?;
    let info = call(&c, &["p2p", "status", "--path", p]).await?;
    assert!(info.contains("epoch: 0"));
    assert_eq!(info, call(&c, &["p2p", "status", "--path", p]).await?);
    assert!(call(&c, &["p2p", "ticket", "--path", p])
        .await?
        .contains("ngp2p1:"));
    assert!(call(&c, &["p2p", "peer", "add", "invalid", "--path", p])
        .await
        .is_err());
    assert!(call(&c, &["p2p", "sync", "--path", p]).await.is_err());
    assert!(call(&c, &["p2p", "equivocations", "--path", p])
        .await?
        .contains("equivocations: 0"));
    call(&c, &["ping", "hello\x1b[31m", "--path", p]).await?;
    let feed = call(&c, &["feed", "--path", p]).await?;
    assert!(feed.contains("hello") && !feed.contains('\x1b'));
    assert!(!c.default_data_dir.join("config.json").exists());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn cli_sync_clone_and_restore() -> Result<(), CliError> {
    use ng_p2p::{P2pNode, P2pNodeConfig, P2pRepoStore, PinningPolicy};
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let alice = context(&root.join("alice"));
    let bob = context(&root.join("bob"));
    let repo = root.join("repo");
    let a = repo.to_str().unwrap();
    let clone = root.join("clone");
    let b = clone.to_str().unwrap();
    let invite = root.join("bob.json");
    let bundle = invite.to_str().unwrap();
    let seed = P2pNode::start(
        P2pNodeConfig::loopback(),
        P2pRepoStore::open(&root.join("seed"), PinningPolicy::open_with_quota()).await?,
    )
    .await?;
    let bare = seed.ticket(None).await?.encode()?;
    let id = seed.node_id().to_string();
    for c in [&alice, &bob] {
        call(c, &["identity", "init", "--p2p"]).await?;
    }
    call(&bob, &["identity", "export-bundle", "--out", bundle]).await?;
    call(&alice, &["repo", "init", "demo", "--p2p", "--path", a]).await?;
    std::fs::write(repo.join("a.txt"), "initial")?;
    ng_vcs::create_worktree_commit(&repo, "initial", "tester", "test@example.com", None).unwrap();
    call(&alice, &["push", "--path", a]).await?;
    call(&alice, &["invite", bundle, "--role", "member", "--path", a]).await?;
    call(&alice, &["p2p", "peer", "add", &bare, "--path", a]).await?;
    assert!(call(&alice, &["p2p", "peer", "list", "--path", a])
        .await?
        .contains(&id));
    call(&alice, &["p2p", "sync", "--path", a]).await?;
    let output = call(&alice, &["p2p", "ticket", "--peer", &id, "--path", a]).await?;
    let ticket = output
        .split_whitespace()
        .find(|v| v.starts_with("ngp2p1:"))
        .unwrap();
    call(&bob, &["clone", "--p2p", ticket, b]).await?;
    assert_eq!(std::fs::read_to_string(clone.join("a.txt"))?, "initial");
    call(&bob, &["ping", "hello alice", "--path", b]).await?;
    call(&bob, &["p2p", "sync", "--path", b]).await?;
    call(&alice, &["fetch", "--path", a]).await?;
    assert!(call(&alice, &["feed", "--path", a])
        .await?
        .contains("hello alice"));
    call(&alice, &["p2p", "peer", "remove", &id, "--path", a]).await?;
    assert!(!call(&alice, &["p2p", "peer", "list", "--path", a])
        .await?
        .contains(&id));
    seed.shutdown().await?;
    let archive = root.join("out.ngbak");
    let backup = archive.to_str().unwrap();
    call(&alice, &["backup", "export", "--out", backup, "--path", a]).await?;
    let restored = root.join("restored");
    let fresh = CliContext {
        vault: alice.vault.clone(),
        ..context(&root.join("fresh"))
    };
    call(
        &fresh,
        &[
            "backup",
            "restore",
            backup,
            "--to",
            restored.to_str().unwrap(),
        ],
    )
    .await?;
    assert_eq!(std::fs::read_to_string(restored.join("a.txt"))?, "initial");
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_peer_does_not_block_sync_fetch_or_pull() -> Result<(), CliError> {
    use ng_p2p::{P2pNode, P2pNodeConfig, P2pRepoStore, PinningPolicy};
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let alice = context(&root.join("alice"));
    let bob = context(&root.join("bob"));
    let repo_a = root.join("repo_a");
    let a = repo_a.to_str().unwrap();
    let repo_b = root.join("repo_b");
    let b = repo_b.to_str().unwrap();
    let invite = root.join("bob.json");
    let bundle = invite.to_str().unwrap();
    let dead = P2pNode::start(
        P2pNodeConfig::loopback(),
        P2pRepoStore::open(&root.join("dead"), PinningPolicy::open_with_quota()).await?,
    )
    .await?;
    let dead_ticket = dead.ticket(None).await?.encode()?;
    dead.shutdown().await?;
    let live = P2pNode::start(
        P2pNodeConfig::loopback(),
        P2pRepoStore::open(&root.join("live"), PinningPolicy::open_with_quota()).await?,
    )
    .await?;
    let live_ticket = live.ticket(None).await?.encode()?;
    let live_id = live.node_id().to_string();

    call(&alice, &["identity", "init", "--p2p"]).await?;
    call(&bob, &["identity", "init", "--p2p"]).await?;
    call(&bob, &["identity", "export-bundle", "--out", bundle]).await?;
    call(
        &alice,
        &[
            "repo",
            "init",
            "demo",
            "--p2p",
            "--social-history",
            "full",
            "--path",
            a,
        ],
    )
    .await?;
    call(&alice, &["ping", "before-invite", "--path", a]).await?;
    std::fs::write(repo_a.join("a.txt"), "v1")?;
    ng_vcs::create_worktree_commit(&repo_a, "v1", "tester", "test@example.com", None).unwrap();
    call(&alice, &["push", "--path", a]).await?;
    call(
        &alice,
        &[
            "invite",
            bundle,
            "--role",
            "member",
            "--grant-social-history",
            "--path",
            a,
        ],
    )
    .await?;
    // Register offline peer FIRST, live peer SECOND.
    call(&alice, &["p2p", "peer", "add", &dead_ticket, "--path", a]).await?;
    call(&alice, &["p2p", "peer", "add", &live_ticket, "--path", a]).await?;
    let sync_out = call(&alice, &["p2p", "sync", "--path", a]).await?;
    assert!(
        sync_out.contains("warning:"),
        "expected offline warning: {sync_out}"
    );
    assert!(
        sync_out.contains("peers: 1/2"),
        "unexpected sync output: {sync_out}"
    );

    let ticket_out = call(&alice, &["p2p", "ticket", "--peer", &live_id, "--path", a]).await?;
    let ticket = ticket_out
        .split_whitespace()
        .find(|v| v.starts_with("ngp2p1:"))
        .unwrap();
    call(&bob, &["clone", "--p2p", ticket, b]).await?;
    assert!(call(&bob, &["feed", "--path", b])
        .await?
        .contains("before-invite"));

    // Bob adds offline peer FIRST before live seed, Alice pushes v2.
    call(&bob, &["p2p", "peer", "remove", &live_id, "--path", b]).await?;
    call(&bob, &["p2p", "peer", "add", &dead_ticket, "--path", b]).await?;
    call(&bob, &["p2p", "peer", "add", &live_ticket, "--path", b]).await?;
    std::fs::write(repo_a.join("a.txt"), "v2")?;
    ng_vcs::create_worktree_commit(&repo_a, "v2", "tester", "test@example.com", None).unwrap();
    call(&alice, &["push", "--path", a]).await?;
    call(&alice, &["p2p", "sync", "--path", a]).await?;

    let fetch_out = call(&bob, &["fetch", "--path", b]).await?;
    assert!(
        fetch_out.contains("warning:"),
        "expected offline warning: {fetch_out}"
    );
    let remote_ref = fetch_out
        .lines()
        .find(|l| l.starts_with("refs/remotes/p2p/"))
        .and_then(|l| l.split_whitespace().next())
        .unwrap()
        .to_owned();
    let pull_out = call(&bob, &["pull", "--path", b, "--remote-ref", &remote_ref]).await?;
    assert!(
        pull_out.contains("warning:"),
        "expected offline warning: {pull_out}"
    );
    assert_eq!(std::fs::read_to_string(repo_b.join("a.txt"))?, "v2");

    // When ALL peers are offline, fetch/pull/sync fail cleanly.
    live.shutdown().await?;
    assert!(call(&bob, &["fetch", "--path", b]).await.is_err());
    assert!(call(&bob, &["p2p", "sync", "--path", b]).await.is_err());
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sync_fails_when_all_empty_peers_reject_push() -> Result<(), CliError> {
    use ng_p2p::{P2pNode, P2pNodeConfig, P2pRepoStore, PinningPolicy};
    let temp = tempfile::tempdir()?;
    let root = temp.path();
    let alice = context(&root.join("alice"));
    let repo = root.join("repo");
    let a = repo.to_str().unwrap();

    call(&alice, &["identity", "init", "--p2p"]).await?;
    call(&alice, &["repo", "init", "demo", "--p2p", "--path", a]).await?;

    // Empty OpenWithQuota(max_repos=0) peer returns NotFound on pull and Quota on push.
    let quota_seed = P2pNode::start(
        P2pNodeConfig::loopback(),
        P2pRepoStore::open(
            &root.join("quota_seed"),
            PinningPolicy::OpenWithQuota {
                max_repos: 0,
                max_repo_bytes: 0,
                max_total_bytes: 0,
            },
        )
        .await?,
    )
    .await?;
    let quota_ticket = quota_seed.ticket(None).await?.encode()?;
    let quota_id = quota_seed.node_id().to_string();

    // Default-deny allowlist peer rejects pull with Denied.
    let deny_seed = P2pNode::start(
        P2pNodeConfig::loopback(),
        P2pRepoStore::open(&root.join("deny_seed"), PinningPolicy::default()).await?,
    )
    .await?;
    let deny_ticket = deny_seed.ticket(None).await?.encode()?;

    call(&alice, &["p2p", "peer", "add", &quota_ticket, "--path", a]).await?;
    let err = call(&alice, &["p2p", "sync", "--path", a])
        .await
        .expect_err("sync must fail when empty peer rejects push with Quota");
    assert!(
        err.to_string().contains("push"),
        "expected push failure detail in error, got: {err}"
    );

    call(&alice, &["p2p", "peer", "remove", &quota_id, "--path", a]).await?;
    call(&alice, &["p2p", "peer", "add", &deny_ticket, "--path", a]).await?;
    let err = call(&alice, &["p2p", "sync", "--path", a])
        .await
        .expect_err("sync must fail when default-deny peer rejects repo");
    assert!(
        err.to_string().contains("pull"),
        "expected pull failure detail in error, got: {err}"
    );

    quota_seed.shutdown().await?;
    deny_seed.shutdown().await?;
    Ok(())
}
