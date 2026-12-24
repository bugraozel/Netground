use std::io::Cursor;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use clap::Parser;
use gix::objs::tree::EntryKind;
use ng_cli::{execute_cli, Cli, CliContext, PassphraseProvider, TtyApprovalGate};
use ng_core::{AllowAllGate, ApprovalAction, DenyAllGate, HumanApprovalGate, MemoryVault};
use ng_server::{build_router, ServerConfig};
use tempfile::TempDir;
use tokio::net::TcpListener;
use zeroize::Zeroizing;

const FORBIDDEN_PLAINTEXTS: &[&str] = &[
    "SuperGizliProje",
    "secret-feature-branch",
    "gizli_algoritma.rs",
    "KUANTUM-999",
    "ilk gizli commit",
    "knk auth tarafini guncelledim",
    "eyw knk ben de testi ekledim",
    "bob test commit",
    "gizli-snapshot-label",
];

async fn spawn_server() -> (SocketAddr, TempDir, tokio::task::JoinHandle<()>) {
    let tmp = TempDir::new().expect("server tempdir");
    let db_path = tmp.path().join("server.sqlite");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());
    let blob_dir = tmp.path().join("blobs");
    let config = ServerConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        db_url,
        blob_dir,
        registration_invite_code: None,
    };
    let router = build_router(config).await.expect("build_router");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (addr, tmp, handle)
}

async fn run_cli(ctx: &CliContext, args: &[&str]) -> String {
    let cli = Cli::try_parse_from(args).unwrap_or_else(|e| panic!("failed to parse {args:?}: {e}"));
    execute_cli(cli, ctx)
        .await
        .unwrap_or_else(|e| panic!("CLI command {args:?} failed: {e}"))
}

async fn run_cli_err(ctx: &CliContext, args: &[&str]) -> String {
    let cli = Cli::try_parse_from(args).unwrap_or_else(|e| panic!("failed to parse {args:?}: {e}"));
    execute_cli(cli, ctx)
        .await
        .expect_err(&format!("expected CLI command {args:?} to fail"))
        .to_string()
}

fn commit_file_on_branch(
    repo_path: &Path,
    branch_name: &str,
    rel_path: &str,
    content: &[u8],
    message: &str,
    parent: Option<gix::ObjectId>,
) -> gix::ObjectId {
    let repo = gix::open(repo_path).expect("open git repo");
    let base_tree = match parent {
        Some(pid) => repo.find_commit(pid).unwrap().tree().unwrap(),
        None => repo.empty_tree(),
    };
    let mut editor = base_tree.edit().unwrap();
    let blob_id = repo.write_blob(content).unwrap().detach();
    editor.upsert(rel_path, EntryKind::Blob, blob_id).unwrap();
    let tree_id = editor.write().unwrap().detach();

    let sig = gix::actor::Signature {
        name: "Developer".into(),
        email: "dev@netground.invalid".into(),
        time: gix::date::Time {
            seconds: 1_766_580_000,
            offset: 0,
        },
    };
    let mut time_buf = Default::default();
    let sig_ref = sig.to_ref(&mut time_buf);
    let parents: Vec<gix::ObjectId> = parent.into_iter().collect();
    let branch_ref = format!("refs/heads/{branch_name}");
    let oid = repo
        .commit_as(
            sig_ref,
            sig_ref,
            branch_ref.as_str(),
            message,
            tree_id,
            parents,
        )
        .unwrap()
        .detach();

    let git_dir = if repo_path.join(".git").is_dir() {
        repo_path.join(".git")
    } else {
        repo_path.to_path_buf()
    };
    std::fs::write(git_dir.join("HEAD"), format!("ref: {branch_ref}\n")).unwrap();

    let full = repo_path.join(rel_path);
    if let Some(p) = full.parent() {
        std::fs::create_dir_all(p).unwrap();
    }
    std::fs::write(full, content).unwrap();
    oid
}

fn read_branch_head_oid(repo_path: &Path, branch_name: &str) -> gix::ObjectId {
    let repo = gix::open(repo_path).expect("open git repo");
    let mut reference = repo
        .find_reference(&format!("refs/heads/{branch_name}"))
        .expect("find branch ref");
    reference.peel_to_id().expect("peel branch ref").detach()
}

fn extract_field<'a>(output: &'a str, key: &str) -> &'a str {
    let prefix = format!("{key}: ");
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("missing field '{prefix}' in output:\n{output}"))
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read_dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            collect_files_recursive(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[derive(Clone, Default)]
struct SharedWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn tty_approval_gate_requires_explicit_yes_and_prints_action() {
    let out_buf = SharedWriter::default();
    let gate_yes = TtyApprovalGate::with_io(Cursor::new("yes\n"), out_buf.clone());
    let action = ApprovalAction::Push {
        repo_name: "SuperGizliProje".into(),
        message: Some("knk guncelledim".into()),
    };
    assert!(gate_yes.request_approval(&action).await.unwrap());
    let rendered = String::from_utf8(out_buf.0.lock().unwrap().clone()).unwrap();
    assert!(rendered.contains("SuperGizliProje"));
    assert!(rendered.contains("knk guncelledim"));

    let gate_short_y = TtyApprovalGate::with_io(Cursor::new("Y\r\n"), SharedWriter::default());
    assert!(gate_short_y.request_approval(&action).await.unwrap());

    for denied in ["no\n", "n\n", "\n", "", "maybe\n", "yesplease\n"] {
        let gate = TtyApprovalGate::with_io(Cursor::new(denied), SharedWriter::default());
        assert!(
            !gate.request_approval(&action).await.unwrap(),
            "input {denied:?} must be denied"
        );
    }
}

#[tokio::test]
async fn two_developers_collaborate_and_server_stores_zero_plaintext() {
    let (addr, server_tmp, server_handle) = spawn_server().await;
    let base_url = format!("http://{addr}");

    let work_tmp = TempDir::new().expect("work tempdir");
    let alice_data = work_tmp.path().join("alice-data");
    let bob_data = work_tmp.path().join("bob-data");
    let offline_data = work_tmp.path().join("offline-data");
    let exchange_dir = work_tmp.path().join("exchange");
    std::fs::create_dir_all(&exchange_dir).unwrap();

    let alice_bundle = exchange_dir.join("alice.bundle.json");
    let bob_bundle = exchange_dir.join("bob.bundle.json");
    let bob_recovery = exchange_dir.join("bob.recovery.ngkit");
    let alice_repo = work_tmp.path().join("alice-repo");
    let bob_repo = work_tmp.path().join("bob-repo");
    let backup_file = exchange_dir.join("supergizli.ngbak");
    let restored_repo = work_tmp.path().join("restored-repo");

    let alice_ctx = CliContext {
        default_data_dir: alice_data,
        vault: Arc::new(MemoryVault::new()),
        approval_gate: Arc::new(AllowAllGate),
        passphrase_provider: None,
    };
    let bob_passphrase: PassphraseProvider =
        Arc::new(|| Ok(Zeroizing::new("bob-recovery-passphrase-123".to_owned())));
    let bob_ctx = CliContext {
        default_data_dir: bob_data,
        vault: Arc::new(MemoryVault::new()),
        approval_gate: Arc::new(AllowAllGate),
        passphrase_provider: Some(bob_passphrase.clone()),
    };

    // 1. Both developers initialize identities and export bundles + Bob's Recovery Kit.
    let alice_init = run_cli(
        &alice_ctx,
        &["ng", "identity", "init", "--server", &base_url],
    )
    .await;
    assert!(alice_init.contains(&base_url));
    run_cli(
        &alice_ctx,
        &[
            "ng",
            "identity",
            "export-bundle",
            "--out",
            alice_bundle.to_str().unwrap(),
        ],
    )
    .await;

    run_cli(&bob_ctx, &["ng", "identity", "init", "--server", &base_url]).await;
    run_cli(
        &bob_ctx,
        &[
            "ng",
            "identity",
            "export-bundle",
            "--out",
            bob_bundle.to_str().unwrap(),
        ],
    )
    .await;
    run_cli(
        &bob_ctx,
        &[
            "ng",
            "identity",
            "export-recovery",
            "--out",
            bob_recovery.to_str().unwrap(),
        ],
    )
    .await;

    // 2. Both compute identical Safety Numbers.
    let alice_verify = run_cli(&alice_ctx, &["ng", "verify", bob_bundle.to_str().unwrap()]).await;
    let bob_verify = run_cli(&bob_ctx, &["ng", "verify", alice_bundle.to_str().unwrap()]).await;
    assert_eq!(
        extract_field(&alice_verify, "safety_number"),
        extract_field(&bob_verify, "safety_number"),
        "Alice and Bob must compute identical Safety Numbers"
    );

    // 3. Alice initializes repo "SuperGizliProje" and invites Bob.
    let repo_init_out = run_cli(
        &alice_ctx,
        &[
            "ng",
            "repo",
            "init",
            "SuperGizliProje",
            "--path",
            alice_repo.to_str().unwrap(),
        ],
    )
    .await;
    let repo_id = extract_field(&repo_init_out, "repo_id").to_owned();

    // --grant-social-history fails loudly under default from-join policy.
    let grant_err = run_cli_err(
        &alice_ctx,
        &[
            "ng",
            "invite",
            bob_bundle.to_str().unwrap(),
            "--role",
            "member",
            "--path",
            alice_repo.to_str().unwrap(),
            "--grant-social-history",
        ],
    )
    .await;
    assert!(grant_err.contains("social-history") || grant_err.contains("Full"));

    run_cli(
        &alice_ctx,
        &[
            "ng",
            "invite",
            bob_bundle.to_str().unwrap(),
            "--role",
            "member",
            "--path",
            alice_repo.to_str().unwrap(),
        ],
    )
    .await;

    // 4. Alice writes gizli_algoritma.rs on branch secret-feature-branch and pushes with ping.
    let initial_content = r#"const TOP_SECRET_KEY: &str = "KUANTUM-999";"#;
    let commit1 = commit_file_on_branch(
        &alice_repo,
        "secret-feature-branch",
        "gizli_algoritma.rs",
        initial_content.as_bytes(),
        "ilk gizli commit",
        None,
    );
    let alice_push = run_cli(
        &alice_ctx,
        &[
            "ng",
            "push",
            "-m",
            "knk auth tarafini guncelledim haberin olsun",
            "--path",
            alice_repo.to_str().unwrap(),
        ],
    )
    .await;
    let fp_after_alice = extract_field(&alice_push, "state_root_fingerprint").to_owned();

    // 5. Bob clones and reads feed.
    run_cli(
        &bob_ctx,
        &["ng", "clone", &repo_id, bob_repo.to_str().unwrap()],
    )
    .await;
    let bob_file = std::fs::read_to_string(bob_repo.join("gizli_algoritma.rs")).unwrap();
    assert_eq!(bob_file, initial_content);

    let bob_feed = run_cli(
        &bob_ctx,
        &["ng", "feed", "--path", bob_repo.to_str().unwrap()],
    )
    .await;
    assert!(bob_feed.contains("knk auth tarafini guncelledim haberin olsun"));
    assert!(bob_feed.contains(&fp_after_alice));

    // 6. Bob edits file, commits, pushes ping; Alice pulls and reads feed.
    let updated_content =
        "const TOP_SECRET_KEY: &str = \"KUANTUM-999\";\nfn test_ok() -> bool { true }\n";
    let bob_parent = read_branch_head_oid(&bob_repo, "secret-feature-branch");
    assert_eq!(bob_parent, commit1);
    commit_file_on_branch(
        &bob_repo,
        "secret-feature-branch",
        "gizli_algoritma.rs",
        updated_content.as_bytes(),
        "bob test commit",
        Some(bob_parent),
    );
    run_cli(
        &bob_ctx,
        &[
            "ng",
            "push",
            "-m",
            "eyw knk ben de testi ekledim",
            "--path",
            bob_repo.to_str().unwrap(),
        ],
    )
    .await;

    run_cli(
        &alice_ctx,
        &["ng", "pull", "--path", alice_repo.to_str().unwrap()],
    )
    .await;
    let alice_file = std::fs::read_to_string(alice_repo.join("gizli_algoritma.rs")).unwrap();
    assert_eq!(alice_file, updated_content);

    let alice_feed = run_cli(
        &alice_ctx,
        &["ng", "feed", "--path", alice_repo.to_str().unwrap()],
    )
    .await;
    assert!(alice_feed.contains("eyw knk ben de testi ekledim"));

    // 7. Backup snapshot + export (online) + cold backup restore (completely offline with NO config.json and EMPTY vault!).
    let snap_out = run_cli(
        &alice_ctx,
        &[
            "ng",
            "backup",
            "snapshot",
            "--label",
            "gizli-snapshot-label",
            "--path",
            alice_repo.to_str().unwrap(),
        ],
    )
    .await;
    assert!(snap_out.contains("snapshot created"));

    run_cli(
        &alice_ctx,
        &[
            "ng",
            "backup",
            "export",
            "--out",
            backup_file.to_str().unwrap(),
            "--path",
            alice_repo.to_str().unwrap(),
        ],
    )
    .await;

    let offline_restore_ctx = CliContext {
        default_data_dir: offline_data,
        vault: Arc::new(MemoryVault::new()),
        approval_gate: Arc::new(AllowAllGate),
        passphrase_provider: Some(bob_passphrase),
    };
    run_cli(
        &offline_restore_ctx,
        &[
            "ng",
            "backup",
            "restore",
            backup_file.to_str().unwrap(),
            "--recovery",
            bob_recovery.to_str().unwrap(),
            "--to",
            restored_repo.to_str().unwrap(),
        ],
    )
    .await;
    let restored_file = std::fs::read_to_string(restored_repo.join("gizli_algoritma.rs")).unwrap();
    assert_eq!(restored_file, updated_content);
    let restored_feed = run_cli(
        &bob_ctx,
        &["ng", "feed", "--path", restored_repo.to_str().unwrap()],
    )
    .await;
    assert!(restored_feed.contains("eyw knk ben de testi ekledim"));

    // 8. Policy update to strict mode blocks ping when approval gate denies.
    run_cli(
        &alice_ctx,
        &[
            "ng",
            "repo",
            "policy",
            "--path",
            alice_repo.to_str().unwrap(),
            "--strict",
            "on",
        ],
    )
    .await;
    let policy_show = run_cli(
        &alice_ctx,
        &[
            "ng",
            "repo",
            "policy",
            "--path",
            alice_repo.to_str().unwrap(),
        ],
    )
    .await;
    assert!(policy_show.contains("strict=on"));
    let alice_deny_ctx = CliContext {
        default_data_dir: alice_ctx.default_data_dir.clone(),
        vault: alice_ctx.vault.clone(),
        approval_gate: Arc::new(DenyAllGate),
        passphrase_provider: None,
    };
    let denied_err = run_cli_err(
        &alice_deny_ctx,
        &[
            "ng",
            "ping",
            "should-be-blocked",
            "--path",
            alice_repo.to_str().unwrap(),
        ],
    )
    .await;
    assert!(denied_err.to_lowercase().contains("approval"));

    // 9. Alice revokes Bob; Bob's fetch is subsequently rejected by the server.
    let bob_hash = extract_field(&alice_verify, "pubkey_hash");
    run_cli(
        &alice_ctx,
        &[
            "ng",
            "member",
            "revoke",
            bob_hash,
            "--path",
            alice_repo.to_str().unwrap(),
        ],
    )
    .await;
    let bob_fetch_err = run_cli_err(
        &bob_ctx,
        &["ng", "fetch", "--path", bob_repo.to_str().unwrap()],
    )
    .await;
    assert!(
        bob_fetch_err.to_lowercase().contains("forbidden")
            || bob_fetch_err.to_lowercase().contains("unauthorized")
            || bob_fetch_err.to_lowercase().contains("403"),
        "expected revoked fetch error, got: {bob_fetch_err}"
    );

    // 10. ZERO-KNOWLEDGE LEAK SCAN (Review Focus #5):
    //    Scan EVERY file under the server temp directory (SQLite DB + WAL/SHM + every blob file).
    let mut server_files = Vec::new();
    collect_files_recursive(server_tmp.path(), &mut server_files);
    assert!(
        server_files.len() >= 2,
        "expected SQLite DB plus encrypted blob files, found: {server_files:?}"
    );

    let mut blob_files_seen = 0usize;
    let mut server_sqlite_seen = false;
    let mut total_db_bytes = 0usize;
    let mut total_blob_bytes = 0usize;
    let server_sqlite_path = server_tmp.path().join("server.sqlite");
    let blobs_dir = server_tmp.path().join("blobs");
    for path in &server_files {
        let raw = std::fs::read(path)
            .unwrap_or_else(|e| panic!("failed to read server file {}: {e}", path.display()));
        if path == &server_sqlite_path {
            server_sqlite_seen = true;
            assert!(
                !raw.is_empty(),
                "expected server.sqlite to be non-empty: {}",
                path.display()
            );
        }
        if path.starts_with(&blobs_dir) {
            blob_files_seen += 1;
            assert!(
                !raw.is_empty(),
                "expected encrypted blob file to be non-empty: {}",
                path.display()
            );
            total_blob_bytes += raw.len();
        }
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.contains("server.sqlite"))
        {
            total_db_bytes += raw.len();
        }
        for forbidden in FORBIDDEN_PLAINTEXTS {
            assert!(
                !contains_subsequence(&raw, forbidden.as_bytes()),
                "ZERO-KNOWLEDGE LEAK DETECTED: found {forbidden:?} in server file {}",
                path.display()
            );
        }
    }
    assert!(server_sqlite_seen, "expected server.sqlite to exist");
    assert!(total_db_bytes > 0, "expected non-empty SQLite DB bytes");
    assert!(
        blob_files_seen >= 1,
        "expected at least one encrypted blob file"
    );
    assert!(
        total_blob_bytes > 0,
        "expected non-empty encrypted blob bytes"
    );

    server_handle.abort();
}

#[tokio::test]
async fn non_feed_cli_outputs_sanitize_terminal_control_sequences() {
    let (addr, _server_tmp, server_handle) = spawn_server().await;
    let base_url = format!("http://{addr}");
    let work_tmp = TempDir::new().unwrap();
    let ctx = CliContext {
        default_data_dir: work_tmp.path().join("data"),
        vault: Arc::new(MemoryVault::new()),
        approval_gate: Arc::new(AllowAllGate),
        passphrase_provider: None,
    };
    let repo_dir = work_tmp.path().join("repo");

    run_cli(&ctx, &["ng", "identity", "init", "--server", &base_url]).await;
    let init_out = run_cli(
        &ctx,
        &[
            "ng",
            "repo",
            "init",
            "safe\x1b[2J\rname",
            "--path",
            repo_dir.to_str().unwrap(),
        ],
    )
    .await;
    assert!(!init_out.contains('\x1b'));
    assert!(!init_out.contains('\r'));
    assert!(init_out.contains("safe name"));

    let ping_out = run_cli(
        &ctx,
        &[
            "ng",
            "ping",
            "hi\x1b]0;spoof\x07\nthere",
            "--path",
            repo_dir.to_str().unwrap(),
        ],
    )
    .await;
    assert!(!ping_out.contains('\x1b'));
    assert!(!ping_out.contains('\x07'));
    assert!(!ping_out.contains("spoof"));
    assert!(ping_out.contains("hi there"));

    server_handle.abort();
}
