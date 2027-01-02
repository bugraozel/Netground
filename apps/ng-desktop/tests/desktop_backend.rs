use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use ng_core::{
    load_repo_state, save_repo_state, AllowAllGate, CoreError, MemoryVault, SecretVault,
};
use ng_crypto::{CodeHistoryPolicy, RepoPolicy, Role, SocialHistoryPolicy};
use ng_desktop::{DesktopBackend, DesktopBackendError, RepoPolicyView, WorkspaceOverview};
use ng_mcp::{
    AgentTier, AuditDecision, AuditEntry, DesktopApprovalBridge, DesktopIpcApprovalGate,
    EncryptedAuditLog, McpClientKind, McpError, McpPolicyStore, McpRouter, DESKTOP_APPROVAL_FILE,
};
use ng_server::{build_router, ServerConfig};
use ng_social::ReviewStatus;
use ng_sync::{HttpWsTransport, SyncError, SyncTransport as _};
use ng_vcs::create_worktree_commit;
use sqlx::Row as _;
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

struct TestServer {
    _tmp: TempDir,
    url: String,
    db_path: PathBuf,
    blob_dir: PathBuf,
    handle: JoinHandle<()>,
}

impl TestServer {
    async fn start() -> Self {
        let tmp = TempDir::new().expect("tempdir");
        let db_path = tmp.path().join("server.db");
        let blob_dir = tmp.path().join("blobs");
        let db_url = format!("sqlite://{}", db_path.display());

        let router = build_router(ServerConfig {
            bind_addr: SocketAddr::from(([127, 0, 0, 1], 0)),
            db_url,
            blob_dir: blob_dir.clone(),
            registration_invite_code: None,
        })
        .await
        .expect("build ng-server router");

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        Self {
            _tmp: tmp,
            url: format!("http://{addr}"),
            db_path,
            blob_dir,
            handle,
        }
    }

    async fn dump_all_raw_server_bytes(&self) -> Vec<u8> {
        let mut all = Vec::new();
        let db_url = format!("sqlite://{}", self.db_path.display());
        let pool = sqlx::SqlitePool::connect(&db_url)
            .await
            .expect("connect sqlite for audit");

        let social_rows = sqlx::query("SELECT event_bytes FROM social_events")
            .fetch_all(&pool)
            .await
            .expect("query social_events");
        for row in social_rows {
            let bytes: Vec<u8> = row.get("event_bytes");
            all.extend_from_slice(&bytes);
        }

        let manifest_rows = sqlx::query("SELECT manifest_bytes FROM manifests")
            .fetch_all(&pool)
            .await
            .expect("query manifests");
        for row in manifest_rows {
            let bytes: Vec<u8> = row.get("manifest_bytes");
            all.extend_from_slice(&bytes);
        }

        let epoch_rows = sqlx::query("SELECT bundle_bytes FROM epochs")
            .fetch_all(&pool)
            .await
            .expect("query epochs");
        for row in epoch_rows {
            let bytes: Vec<u8> = row.get("bundle_bytes");
            all.extend_from_slice(&bytes);
        }

        let snap_rows = sqlx::query("SELECT label_encrypted_bytes FROM snapshots")
            .fetch_all(&pool)
            .await
            .expect("query snapshots");
        for row in snap_rows {
            let bytes: Vec<u8> = row.get("label_encrypted_bytes");
            all.extend_from_slice(&bytes);
        }

        pool.close().await;

        fn walk_dir(dir: &std::path::Path, out: &mut Vec<u8>) {
            if let Ok(entries) = std::fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_dir() {
                        walk_dir(&path, out);
                    } else if let Ok(data) = std::fs::read(&path) {
                        out.extend_from_slice(&data);
                    }
                }
            }
        }
        walk_dir(&self.blob_dir, &mut all);
        all
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn make_backend(data_dir: PathBuf) -> (DesktopBackend, Arc<MemoryVault>) {
    let vault = Arc::new(MemoryVault::new());
    let backend = DesktopBackend::new(
        data_dir,
        Arc::clone(&vault) as Arc<dyn SecretVault>,
        Arc::new(AllowAllGate),
    );
    (backend, vault)
}

fn default_full_policy() -> RepoPolicy {
    RepoPolicy {
        social_history: SocialHistoryPolicy::Full,
        code_history: CodeHistoryPolicy::Full,
        strict_human_presence: false,
    }
}

#[tokio::test]
async fn crypto_proof_is_honest_for_unsigned_dirty_unpushed_signed_and_tampered_states() {
    let server = TestServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (alice, _vault) = make_backend(tmp.path().join("alice-data"));
    let repo_dir = tmp.path().join("my-repo");
    std::fs::create_dir_all(&repo_dir).unwrap();

    alice
        .init_identity(&format!("{}/", server.url), None)
        .await
        .unwrap();
    assert_eq!(
        alice.server_url().unwrap().as_deref(),
        Some(server.url.as_str())
    );

    let config_json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(alice.data_dir().join("config.json")).unwrap())
            .unwrap();
    assert_eq!(config_json["server_url"], server.url);

    let ws = alice
        .init_repo(&repo_dir, "netground-demo", default_full_policy())
        .await
        .unwrap();
    let repo_id = ws.repo_id;

    // 1. Fresh repo with no signed manifest yet -> NOT verified.
    let proof_empty = alice.get_crypto_proof(repo_id, None).unwrap();
    assert!(!proof_empty.verified);
    assert_eq!(proof_empty.status_label, "Yerel Değişiklik — İmzalanmadı");
    assert!(!proof_empty.key_commitment_verified);

    // 2. Uncommitted worktree edit -> NOT verified, positive added lines.
    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    std::fs::write(
        repo_dir.join("src/main.rs"),
        "fn main() {\n    println!(\"hello\");\n}\n",
    )
    .unwrap();
    let status_dirty = alice.get_repo_status(repo_id).unwrap();
    assert_eq!(status_dirty.untracked, vec!["src/main.rs"]);
    let proof_dirty = alice.get_crypto_proof(repo_id, None).unwrap();
    assert!(!proof_dirty.verified);
    assert_eq!(proof_dirty.status_label, "Yerel Değişiklik — İmzalanmadı");
    assert!(!proof_dirty.key_commitment_verified);
    assert!(proof_dirty.changed_lines_added >= 3);

    // 3. Commit and push -> live Ed25519 + ML-DSA-65 + CMT-4 key_commitment verified.
    let pushed = alice
        .commit_and_push(
            repo_id,
            "initial commit",
            "Alice",
            "alice@example.invalid",
            None,
            Some("knk güncelledim".into()),
        )
        .await
        .unwrap();
    assert_eq!(pushed.receipt.manifest_seq, 1);

    let files = alice.list_repo_files(repo_id, None).unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].path, "src/main.rs");
    let file_view = alice.read_repo_file(repo_id, "src/main.rs", None).unwrap();
    assert!(file_view.content.unwrap().contains("hello"));
    let commits = alice.get_commit_history(repo_id, None, 10).unwrap();
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0].oid, pushed.commit_oid);

    let proof_head = alice.get_crypto_proof(repo_id, None).unwrap();
    assert!(proof_head.verified);
    assert_eq!(proof_head.status_label, "Doğrulandı (Ed25519 + ML-DSA-65)");
    assert_eq!(proof_head.signature_scheme, "Ed25519 + ML-DSA-65");
    assert!(proof_head.key_commitment_verified);
    assert_eq!(proof_head.epoch, 0);
    assert_eq!(proof_head.manifest_seq, 1);
    assert_eq!(
        proof_head.state_root_fingerprint.as_deref(),
        Some(pushed.receipt.state_root_fingerprint.as_str())
    );
    assert_eq!(
        proof_head.commit_oid.as_deref(),
        Some(pushed.commit_oid.as_str())
    );
    assert!(proof_head.author_pubkey_hash.is_some());
    assert!(proof_head.timestamp_unix.is_some());
    assert!(proof_head.changed_lines_added >= 3);
    assert_eq!(proof_head.changed_lines_removed, 0);

    // 4. Local uncommitted edit after push -> HEAD view becomes unsigned, old commit stays verified.
    std::fs::write(
        repo_dir.join("src/main.rs"),
        "fn main() {\n    println!(\"dirty\");\n}\n",
    )
    .unwrap();
    let diff = alice.get_repo_diff(repo_id, None, None).unwrap();
    assert!(diff.contains("-    println!(\"hello\");"));
    assert!(diff.contains("+    println!(\"dirty\");"));

    let proof_after_edit = alice.get_crypto_proof(repo_id, None).unwrap();
    assert!(!proof_after_edit.verified);
    assert_eq!(
        proof_after_edit.status_label,
        "Yerel Değişiklik — İmzalanmadı"
    );
    assert!(!proof_after_edit.key_commitment_verified);
    assert_eq!(proof_after_edit.changed_lines_added, 1);
    assert_eq!(proof_after_edit.changed_lines_removed, 1);

    let proof_pinned_commit = alice
        .get_crypto_proof(repo_id, Some(&pushed.commit_oid))
        .unwrap();
    assert!(proof_pinned_commit.verified);
    assert!(proof_pinned_commit.key_commitment_verified);
    assert_eq!(
        proof_pinned_commit.status_label,
        "Doğrulandı (Ed25519 + ML-DSA-65)"
    );

    // 5. Local unpushed commit (clean worktree!) -> MUST report unsigned!
    let (unpushed_oid, _) = create_worktree_commit(
        &repo_dir,
        "local only",
        "Alice",
        "alice@example.invalid",
        None,
    )
    .unwrap();
    let proof_unpushed_head = alice.get_crypto_proof(repo_id, None).unwrap();
    assert!(!proof_unpushed_head.verified);
    assert_eq!(
        proof_unpushed_head.status_label,
        "Yerel Değişiklik — İmzalanmadı"
    );
    assert!(!proof_unpushed_head.key_commitment_verified);

    let proof_unpushed_explicit = alice
        .get_crypto_proof(repo_id, Some(&unpushed_oid))
        .unwrap();
    assert!(!proof_unpushed_explicit.verified);
    assert!(!proof_unpushed_explicit.key_commitment_verified);

    // 6a. Tampered manifest signature with stale pin hash -> MUST NOT report verified!
    let original_state = load_repo_state(&repo_dir).unwrap();
    let mut tampered_sig_stale_pin = original_state.clone();
    tampered_sig_stale_pin
        .latest_manifest
        .as_mut()
        .unwrap()
        .signature
        .ed25519_sig[0] ^= 0xFF;
    save_repo_state(&repo_dir, &tampered_sig_stale_pin).unwrap();

    let proof_stale_pin = alice
        .get_crypto_proof(repo_id, Some(&pushed.commit_oid))
        .unwrap();
    assert!(!proof_stale_pin.verified);
    assert!(!proof_stale_pin.key_commitment_verified);
    assert_eq!(proof_stale_pin.status_label, "Doğrulama Başarısız");

    // 6b. Tampered manifest signature with updated pin hash -> reaches live verify_and_decrypt_manifest!
    let mut tampered_sig_matching_pin = original_state.clone();
    let sig_manifest = tampered_sig_matching_pin.latest_manifest.as_mut().unwrap();
    sig_manifest.signature.ed25519_sig[0] ^= 0xFF;
    let new_sig_hash = sig_manifest.state_hash();
    tampered_sig_matching_pin.pin.manifest_hash = new_sig_hash;
    save_repo_state(&repo_dir, &tampered_sig_matching_pin).unwrap();

    let proof_bad_sig = alice
        .get_crypto_proof(repo_id, Some(&pushed.commit_oid))
        .unwrap();
    assert!(!proof_bad_sig.verified);
    assert!(!proof_bad_sig.key_commitment_verified);
    assert_eq!(proof_bad_sig.status_label, "Doğrulama Başarısız");

    // 6c. Tampered CMT-4 key_commitment with updated pin hash -> rejected cleanly!
    let mut tampered_cmt = original_state;
    let cmt_manifest = tampered_cmt.latest_manifest.as_mut().unwrap();
    cmt_manifest.encrypted_payload.key_commitment[0] ^= 0xFF;
    let new_cmt_hash = cmt_manifest.state_hash();
    tampered_cmt.pin.manifest_hash = new_cmt_hash;
    save_repo_state(&repo_dir, &tampered_cmt).unwrap();

    let proof_bad_cmt = alice
        .get_crypto_proof(repo_id, Some(&pushed.commit_oid))
        .unwrap();
    assert!(!proof_bad_cmt.verified);
    assert!(!proof_bad_cmt.key_commitment_verified);
    assert_eq!(proof_bad_cmt.status_label, "Doğrulama Başarısız");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn encrypted_channels_inline_commit_refs_review_bridge_safety_numbers_and_palette() {
    let server = TestServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (alice, alice_vault) = make_backend(tmp.path().join("alice-data"));
    let (bob, _bv) = make_backend(tmp.path().join("bob-data"));
    let alice_repo = tmp.path().join("alice-repo");
    let bob_repo = tmp.path().join("bob-repo");
    std::fs::create_dir_all(&alice_repo).unwrap();

    alice.init_identity(&server.url, None).await.unwrap();
    bob.init_identity(&server.url, None).await.unwrap();

    let ws = alice
        .init_repo(&alice_repo, "AlphaCore", default_full_policy())
        .await
        .unwrap();
    let repo_id = ws.repo_id;

    std::fs::create_dir_all(alice_repo.join("src")).unwrap();
    std::fs::write(
        alice_repo.join("src/lib.rs"),
        "pub fn answer() -> u32 { 42 }\n",
    )
    .unwrap();
    let pushed = alice
        .commit_and_push(
            repo_id,
            "Add answer helper",
            "Alice",
            "alice@example.invalid",
            None,
            Some("knk güncelledim".into()),
        )
        .await
        .unwrap();
    let short6 = &pushed.commit_oid[..6];

    let bob_invite_json = bob.export_invite_bundle(None).unwrap();
    alice
        .invite_member(repo_id, &bob_invite_json, Role::Member)
        .await
        .unwrap();

    let pulled = bob.clone_repo(repo_id, &bob_repo).await.unwrap();
    assert_eq!(
        pulled.checked_out_commit.as_deref(),
        Some(pushed.commit_oid.as_str())
    );

    // Alice sends encrypted message to #duyurular referencing #<short6> and a custom #mimari channel.
    alice
        .send_channel_message(
            repo_id,
            "duyurular",
            &format!("Yeni surum hazir, #{short6} inceleyin!"),
        )
        .await
        .unwrap();
    alice
        .send_channel_message(repo_id, "mimari", "Moduler katman notu")
        .await
        .unwrap();
    alice
        .send_review_comment(
            repo_id,
            pushed.commit_oid.clone(),
            "src/lib.rs".into(),
            1,
            1,
            "Bu satir cok temiz".into(),
            ReviewStatus::Lgtm,
        )
        .await
        .unwrap();
    alice
        .send_commit_ping(
            repo_id,
            "ekstra commit ping",
            Some(pushed.commit_oid.clone()),
        )
        .await
        .unwrap();

    // Bob fetches and reads channels.
    bob.fetch_repo(repo_id).await.unwrap();
    let channels = bob.list_channels(repo_id).await.unwrap();
    let names: Vec<&str> = channels.iter().map(|c| c.name.as_str()).collect();
    assert!(names.contains(&"genel"));
    assert!(names.contains(&"duyurular"));
    assert!(names.contains(&"sistem-olaylari"));
    assert!(names.contains(&"mimari"));

    let duyurular = bob
        .read_channel_messages(repo_id, Some("duyurular"))
        .await
        .unwrap();
    assert_eq!(duyurular.len(), 1);
    assert_eq!(duyurular[0].channel, "duyurular");
    assert_eq!(
        duyurular[0].message,
        format!("Yeni surum hazir, #{short6} inceleyin!")
    );
    assert!(duyurular[0].verified);
    assert_eq!(duyurular[0].inline_commit_refs.len(), 1);
    assert_eq!(duyurular[0].inline_commit_refs[0].oid, pushed.commit_oid);
    assert_eq!(
        duyurular[0].inline_commit_refs[0].message_summary,
        "Add answer helper"
    );

    let genel = bob
        .read_channel_messages(repo_id, Some("genel"))
        .await
        .unwrap();
    assert!(genel
        .iter()
        .any(|m| m.kind == "commit_ping" && m.message == "knk güncelledim" && m.verified));
    assert!(genel.iter().any(|m| {
        m.kind == "review_comment"
            && m.file_path.as_deref() == Some("src/lib.rs")
            && m.line_range == Some((1, 1))
            && m.review_status.as_deref() == Some("lgtm")
            && m.message == "Bu satir cok temiz"
            && m.verified
    }));

    // Zero-knowledge assertion: server raw DB + blob storage must contain ZERO plaintext.
    let raw_server_bytes = server.dump_all_raw_server_bytes().await;
    for secret in [
        "duyurular",
        "mimari",
        "Yeni surum hazir",
        "Moduler katman notu",
        "knk güncelledim",
        "Bu satir cok temiz",
        "ekstra commit ping",
    ] {
        assert!(
            !contains_bytes(&raw_server_bytes, secret.as_bytes()),
            "server leaked plaintext {secret:?}"
        );
    }

    // Safety number parity between Alice and Bob.
    let alice_members = alice.list_repo_members(repo_id).unwrap();
    let bob_members = bob.list_repo_members(repo_id).unwrap();
    assert_eq!(alice_members.len(), 2);
    assert_eq!(bob_members.len(), 2);
    let alice_view_of_bob = alice_members.iter().find(|m| !m.is_self).unwrap();
    let bob_view_of_alice = bob_members.iter().find(|m| !m.is_self).unwrap();
    let bob_self_view = bob_members.iter().find(|m| m.is_self).unwrap();
    assert_eq!(alice_view_of_bob.member_tag, bob_self_view.member_tag);
    assert_ne!(alice_view_of_bob.member_tag, bob_view_of_alice.member_tag);
    assert_eq!(alice_view_of_bob.member_tag.len(), 33);
    assert!(bob_self_view.profile_draft.is_none());
    assert!(bob
        .save_member_profile_draft(repo_id, "Deniz", "@bad name")
        .is_err());
    let profile = bob
        .save_member_profile_draft(repo_id, " Deniz ", "Deniz_42")
        .unwrap();
    assert_eq!(profile.display_name, "Deniz");
    assert_eq!(profile.requested_username, "deniz_42");
    let bob_members = bob.list_repo_members(repo_id).unwrap();
    let bob_self = bob_members.iter().find(|m| m.is_self).unwrap();
    assert_eq!(bob_self.member_tag, bob_self_view.member_tag);
    assert_eq!(bob_self.profile_draft.as_ref(), Some(&profile));
    assert!(alice
        .list_repo_members(repo_id)
        .unwrap()
        .iter()
        .all(|member| member.profile_draft.is_none()));
    assert!(bob_self.confirmed_profile.is_none());
    bob.send_channel_message(repo_id, "genel", "Üye profili doğrulama mesajı")
        .await
        .unwrap();
    alice.fetch_repo(repo_id).await.unwrap();
    verify_profile_exchange(&alice, &bob, repo_id, "Deniz_42").await;
    assert_eq!(
        alice_view_of_bob.safety_number,
        bob_view_of_alice.safety_number
    );
    assert_eq!(
        alice_view_of_bob.safety_number.split_whitespace().count(),
        12
    );

    // Command palette search finds repos, files, commits, and channels case-insensitively.
    let repo_hits = bob.search_palette("alphacore").await.unwrap();
    assert!(repo_hits
        .iter()
        .any(|i| i.kind == "repo" && i.repo_id == repo_id));

    let file_hits = bob.search_palette("LIB.RS").await.unwrap();
    assert!(file_hits
        .iter()
        .any(|i| i.kind == "file" && i.target == "src/lib.rs"));

    let commit_hits = bob.search_palette("answer helper").await.unwrap();
    assert!(commit_hits
        .iter()
        .any(|i| i.kind == "commit" && i.target == pushed.commit_oid));

    let channel_hits = bob.search_palette("duyur").await.unwrap();
    assert!(channel_hits
        .iter()
        .any(|i| i.kind == "channel" && i.target == "duyurular"));
    verify_member_role_changes(&alice, &bob, repo_id).await;
    verify_task_labels(&alice, &bob, &alice_vault, repo_id).await;
    tokio::spawn(async move { Box::pin(verify_chat_channels(&alice, &bob, repo_id)).await })
        .await
        .unwrap();
}

#[tokio::test]
async fn backup_snapshot_restore_policy_revoke_and_mcp_hub_roundtrip() {
    let server = TestServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (alice, alice_vault) = make_backend(tmp.path().join("alice-data"));
    let (bob, _bob_vault) = make_backend(tmp.path().join("bob-data"));
    let repo_dir = tmp.path().join("vault-repo");
    std::fs::create_dir_all(&repo_dir).unwrap();

    alice.init_identity(&server.url, None).await.unwrap();
    bob.init_identity(&server.url, None).await.unwrap();

    let ws = alice
        .init_repo(&repo_dir, "VaultRepo", default_full_policy())
        .await
        .unwrap();
    let repo_id = ws.repo_id;

    std::fs::write(repo_dir.join("README.md"), "# Vault\n").unwrap();
    alice
        .commit_and_push(
            repo_id,
            "seed vault repo",
            "Alice",
            "alice@example.invalid",
            None,
            Some("seed ping".into()),
        )
        .await
        .unwrap();

    // Snapshots with encrypted label decryption.
    let created = alice
        .create_snapshot(repo_id, "v0.1-release")
        .await
        .unwrap();
    assert_eq!(created.label.as_deref(), Some("v0.1-release"));
    let snaps = alice.list_snapshots(repo_id).await.unwrap();
    assert_eq!(snaps.len(), 1);
    assert_eq!(snaps[0].label.as_deref(), Some("v0.1-release"));

    // Export Recovery Kit + .ngbak cold backup, then restore into a fresh directory.
    let kit_path = tmp.path().join("alice.recovery");
    let bak_path = tmp.path().join("vault.ngbak");
    let restore_dir = tmp.path().join("restored-repo");
    alice
        .export_recovery_kit("correct-horse-battery-staple", &kit_path)
        .unwrap();
    let exported = alice.export_cold_backup(repo_id, &bak_path).await.unwrap();
    assert!(exported.archive_bytes > 0);
    assert!(bak_path.exists());

    let restored = alice
        .restore_cold_backup(
            &bak_path,
            &kit_path,
            "correct-horse-battery-staple",
            &restore_dir,
        )
        .await
        .unwrap();
    assert_eq!(restored.repo_id, repo_id);
    assert_eq!(
        std::fs::read_to_string(restore_dir.join("README.md")).unwrap(),
        "# Vault\n"
    );

    // Policy update & member invite/revoke.
    let bob_invite = bob.export_invite_bundle(None).unwrap();
    let bob_pubkey_hex = {
        let bundle: ng_core::MemberInviteBundle = serde_json::from_str(&bob_invite).unwrap();
        let mut h = String::with_capacity(64);
        for b in bundle.pubkey_hash() {
            use std::fmt::Write as _;
            let _ = write!(&mut h, "{b:02x}");
        }
        h
    };
    alice
        .invite_member(repo_id, &bob_invite, Role::Member)
        .await
        .unwrap();
    assert_eq!(alice.list_repo_members(repo_id).unwrap().len(), 2);

    let updated: RepoPolicyView = alice
        .update_repo_policy(
            repo_id,
            ng_core::RepoPolicyPatch {
                strict_human_presence: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(updated.strict_human_presence);
    let overview: WorkspaceOverview = alice.get_overview().await.unwrap();
    assert!(overview.workspaces[0].strict_human_presence);

    let revoke_epoch = alice.revoke_member(repo_id, &bob_pubkey_hex).await.unwrap();
    assert!(revoke_epoch >= 2);
    assert_eq!(alice.list_repo_members(repo_id).unwrap().len(), 1);

    // MCP Hub: config, grants, and encrypted audit log decryption.
    let cfg = alice.get_mcp_config(McpClientKind::Claude, None);
    assert_eq!(cfg.client, "claude");
    assert!(cfg.snippet.contains("netground"));
    assert!(!cfg.snippet.to_ascii_lowercase().contains("secret"));

    alice
        .set_mcp_grant("claude", repo_id, AgentTier::Read)
        .unwrap();
    let grants = alice.list_mcp_grants(Some("claude")).unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].grants[0].repo_id, repo_id);
    assert_eq!(grants[0].grants[0].tier, AgentTier::Read);

    let device = alice_vault.load_device_identity().unwrap().unwrap();
    let audit_log = EncryptedAuditLog::from_device(alice.data_dir(), &device);
    audit_log
        .append(AuditEntry {
            seq: 0,
            timestamp_unix: 1_766_606_954,
            agent_id: "claude".into(),
            repo_id: Some(repo_id),
            action: "list_files".into(),
            required_tier: "read".into(),
            decision: AuditDecision::Allowed,
            detail: "ok".into(),
        })
        .unwrap();
    let entries = alice.read_mcp_audit().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].action, "list_files");

    assert!(alice.revoke_mcp_grant("claude", repo_id).unwrap());
    assert!(alice.list_mcp_grants(Some("claude")).unwrap().is_empty());
}

#[tokio::test]
async fn readonly_member_cannot_post_social_events_and_review_validation_rejects_bad_inputs() {
    let server = TestServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (alice, _av) = make_backend(tmp.path().join("alice-data"));
    let (reader, _rv) = make_backend(tmp.path().join("reader-data"));
    let alice_repo = tmp.path().join("alice-repo");
    let reader_repo = tmp.path().join("reader-repo");
    std::fs::create_dir_all(&alice_repo).unwrap();

    alice.init_identity(&server.url, None).await.unwrap();
    reader.init_identity(&server.url, None).await.unwrap();

    let ws = alice
        .init_repo(&alice_repo, "RoleGuardRepo", default_full_policy())
        .await
        .unwrap();
    let repo_id = ws.repo_id;

    std::fs::create_dir_all(alice_repo.join("src")).unwrap();
    std::fs::write(alice_repo.join("src/main.rs"), "fn main() {}\n").unwrap();
    let pushed = alice
        .commit_and_push(
            repo_id,
            "initial commit",
            "Alice",
            "alice@example.invalid",
            None,
            None,
        )
        .await
        .unwrap();

    // Validation rejects malformed commit_oid and unsafe file_path before hitting server.
    for bad_oid in ["abc", "not-hex", &"a".repeat(41)] {
        let err = alice
            .send_review_comment(
                repo_id,
                bad_oid.into(),
                "src/main.rs".into(),
                1,
                1,
                "bad oid".into(),
                ReviewStatus::CommentOnly,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, DesktopBackendError::InvalidArgument(_)));
    }
    for bad_path in [
        "../secret.rs",
        "/abs/path.rs",
        "src\\main.rs",
        ".git/config",
        ".netground/repo.bin",
        "src/bad\nname.rs",
    ] {
        let err = alice
            .send_review_comment(
                repo_id,
                pushed.commit_oid.clone(),
                bad_path.into(),
                1,
                1,
                "bad path".into(),
                ReviewStatus::CommentOnly,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, DesktopBackendError::InvalidArgument(_)));
    }

    // Invite reader as ReadOnly and clone.
    let reader_invite = reader.export_invite_bundle(None).unwrap();
    alice
        .invite_member(repo_id, &reader_invite, Role::ReadOnly)
        .await
        .unwrap();
    reader.clone_repo(repo_id, &reader_repo).await.unwrap();

    // All three social send paths must fail locally with Forbidden before signing/pushing.
    let err_chat = reader
        .send_channel_message(repo_id, "genel", "nope")
        .await
        .unwrap_err();
    assert!(matches!(
        err_chat,
        DesktopBackendError::Core(CoreError::Sync(SyncError::Forbidden))
    ));

    let err_ping = reader
        .send_commit_ping(repo_id, "nope", Some(pushed.commit_oid.clone()))
        .await
        .unwrap_err();
    assert!(matches!(
        err_ping,
        DesktopBackendError::Core(CoreError::Sync(SyncError::Forbidden))
    ));

    let err_review = reader
        .send_review_comment(
            repo_id,
            pushed.commit_oid,
            "src/main.rs".into(),
            1,
            1,
            "nope".into(),
            ReviewStatus::Lgtm,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        err_review,
        DesktopBackendError::Core(CoreError::Sync(SyncError::Forbidden))
    ));

    // Confirm server feed remained empty.
    alice.fetch_repo(repo_id).await.unwrap();
    let msgs = alice.read_channel_messages(repo_id, None).await.unwrap();
    assert!(msgs.is_empty());
}

#[tokio::test]
async fn live_mcp_ipc_approval_bridge_approves_and_denies_with_encrypted_audit() {
    use std::time::Duration;

    let server = TestServer::start().await;
    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("alice-data");
    let repo_dir = tmp.path().join("alice-repo");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&repo_dir).unwrap();

    let bridge = Arc::new(DesktopApprovalBridge::start(&data_dir).expect("start approval bridge"));
    let discovery_path = data_dir.join(DESKTOP_APPROVAL_FILE);
    assert!(discovery_path.exists());
    let mut rx = bridge.subscribe();

    let vault = Arc::new(MemoryVault::new());
    let alice = DesktopBackend::new(
        &data_dir,
        Arc::clone(&vault) as Arc<dyn SecretVault>,
        Arc::new(AllowAllGate),
    )
    .with_approval_bridge(Arc::clone(&bridge));

    alice.init_identity(&server.url, None).await.unwrap();
    let ws = alice
        .init_repo(&repo_dir, "McpLiveRepo", default_full_policy())
        .await
        .unwrap();
    let repo_id = ws.repo_id;

    std::fs::create_dir_all(repo_dir.join("src")).unwrap();
    std::fs::write(repo_dir.join("src/main.rs"), "fn main() {}\n").unwrap();
    alice
        .commit_and_push(
            repo_id,
            "seed mcp repo",
            "Alice",
            "alice@example.invalid",
            None,
            None,
        )
        .await
        .unwrap();

    alice
        .set_mcp_grant("claude", repo_id, AgentTier::WriteGuarded)
        .unwrap();

    let device = vault.load_device_identity().unwrap().unwrap();
    let root_public = vault.load_root_public().unwrap().unwrap();
    let transport = HttpWsTransport::new(&server.url);
    transport
        .authenticate(root_public.pubkey_hash(), &device.signing)
        .await
        .unwrap();

    let router = Arc::new(McpRouter::new(
        transport,
        Arc::clone(&vault) as Arc<dyn SecretVault>,
        &data_dir,
        Arc::new(McpPolicyStore::new(&data_dir)),
        Arc::new(EncryptedAuditLog::from_device(&data_dir, &device)),
        Arc::new(DesktopIpcApprovalGate::new(&data_dir, "claude")),
    ));

    // Path 1: WriteGuarded call approved live via DesktopApprovalBridge.
    let router_approve = Arc::clone(&router);
    let approve_task = tokio::spawn(async move {
        router_approve
            .call_tool(
                "claude",
                "netground_send_ping",
                serde_json::json!({
                    "repo_id": repo_id,
                    "message": "knk onaylandi"
                }),
            )
            .await
    });

    let pending_req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("approval event must arrive")
        .expect("broadcast channel must stay open");
    assert_eq!(pending_req.agent_id, "claude");
    assert_eq!(bridge.list_pending().len(), 1);
    assert_eq!(alice.get_overview().await.unwrap().pending_approvals, 1);

    bridge.respond(pending_req.request_id, true).unwrap();
    let approve_res = tokio::time::timeout(Duration::from_secs(5), approve_task)
        .await
        .expect("approved tool call must finish")
        .expect("task join");
    assert!(approve_res.is_ok(), "expected Ok, got {approve_res:?}");
    assert!(bridge.list_pending().is_empty());
    assert_eq!(alice.get_overview().await.unwrap().pending_approvals, 0);

    alice.fetch_repo(repo_id).await.unwrap();
    let msgs_after_approve = alice
        .read_channel_messages(repo_id, Some("genel"))
        .await
        .unwrap();
    assert!(msgs_after_approve
        .iter()
        .any(|m| m.message == "knk onaylandi" && m.verified));

    // Path 2: WriteGuarded call denied live via DesktopApprovalBridge.
    let router_deny = Arc::clone(&router);
    let deny_task = tokio::spawn(async move {
        router_deny
            .call_tool(
                "claude",
                "netground_send_ping",
                serde_json::json!({
                    "repo_id": repo_id,
                    "message": "knk reddedildi"
                }),
            )
            .await
    });

    let denied_req = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("second approval event must arrive")
        .expect("broadcast channel must stay open");
    assert_eq!(denied_req.agent_id, "claude");
    assert_eq!(alice.get_overview().await.unwrap().pending_approvals, 1);

    bridge.respond(denied_req.request_id, false).unwrap();
    let deny_res = tokio::time::timeout(Duration::from_secs(5), deny_task)
        .await
        .expect("denied tool call must finish")
        .expect("task join");
    assert!(
        matches!(deny_res, Err(McpError::ApprovalDenied)),
        "expected ApprovalDenied, got {deny_res:?}"
    );
    assert!(bridge.list_pending().is_empty());

    alice.fetch_repo(repo_id).await.unwrap();
    let msgs_after_deny = alice
        .read_channel_messages(repo_id, Some("genel"))
        .await
        .unwrap();
    assert!(
        !msgs_after_deny
            .iter()
            .any(|m| m.message == "knk reddedildi"),
        "denied ping must never reach server feed"
    );

    // Verify encrypted audit log recorded both Approved and DeniedByHuman decisions.
    let audit_entries = alice.read_mcp_audit().unwrap();
    assert_eq!(audit_entries.len(), 2);
    assert_eq!(audit_entries[0].agent_id, "claude");
    assert_eq!(audit_entries[0].action, "netground_send_ping");
    assert_eq!(audit_entries[0].decision, AuditDecision::Approved);
    assert_eq!(audit_entries[1].agent_id, "claude");
    assert_eq!(audit_entries[1].action, "netground_send_ping");
    assert_eq!(audit_entries[1].decision, AuditDecision::DeniedByHuman);

    // Shutdown cleanly removes desktop_approval.json.
    drop(rx);
    drop(alice);
    Arc::try_unwrap(bridge)
        .expect("all bridge clones dropped")
        .shutdown();
    assert!(!discovery_path.exists());
}

#[tokio::test]
async fn app_state_shutdown_tears_down_bridge_and_denies_inflight_request_while_backend_clone_lives(
) {
    use std::time::Duration;

    use ng_core::{ApprovalAction, HumanApprovalGate as _};
    use ng_desktop::AppState;

    let tmp = TempDir::new().unwrap();
    let data_dir = tmp.path().join("state");
    std::fs::create_dir_all(&data_dir).unwrap();

    let bridge = Arc::new(DesktopApprovalBridge::start(&data_dir).expect("start approval bridge"));
    let discovery_path = data_dir.join(DESKTOP_APPROVAL_FILE);
    assert!(discovery_path.exists());
    let mut rx = bridge.subscribe();

    let backend = Arc::new(
        DesktopBackend::new(
            &data_dir,
            Arc::new(MemoryVault::new()) as Arc<dyn SecretVault>,
            Arc::new(AllowAllGate),
        )
        .with_approval_bridge(Arc::clone(&bridge)),
    );
    // Keep an extra Arc<DesktopBackend> clone alive simulating an in-flight command.
    let alive_backend_clone = Arc::clone(&backend);

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let app_state = AppState::new(backend, Arc::clone(&bridge), shutdown_tx);

    let gate = DesktopIpcApprovalGate::new(&data_dir, "claude");
    let inflight = tokio::spawn(async move {
        gate.request_approval(&ApprovalAction::Push {
            repo_name: "shutdown-demo".to_owned(),
            message: Some("waiting".to_owned()),
        })
        .await
    });

    let pending = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("approval request must arrive")
        .expect("broadcast channel must stay open");
    assert_eq!(pending.agent_id, "claude");
    assert_eq!(bridge.list_pending().len(), 1);

    // Tear down AppState while alive_backend_clone and bridge Arcs are still held.
    app_state.shutdown();

    assert!(*shutdown_rx.borrow());
    assert!(
        !discovery_path.exists(),
        "desktop_approval.json must be deleted deterministically on AppState::shutdown()"
    );
    assert!(bridge.list_pending().is_empty());

    let approved = tokio::time::timeout(Duration::from_secs(5), inflight)
        .await
        .expect("in-flight approval request must unblock immediately on teardown")
        .expect("task join")
        .expect("gate fails closed with Ok(false)");
    assert!(!approved, "in-flight approval must fail closed (false)");

    // Second shutdown call is idempotent.
    app_state.shutdown();
    drop(alive_backend_clone);
    drop(bridge);
    drop(rx);
}

#[tokio::test]
async fn commit_and_push_preflights_auth_role_and_strict_gate_before_creating_local_commit() {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use ng_core::{ApprovalAction, HumanApprovalGate};

    struct CountingGate {
        allow: AtomicBool,
        calls: AtomicUsize,
    }

    impl HumanApprovalGate for CountingGate {
        fn request_approval<'life0, 'life1, 'async_trait>(
            &'life0 self,
            _action: &'life1 ApprovalAction,
        ) -> Pin<Box<dyn Future<Output = Result<bool, CoreError>> + Send + 'async_trait>>
        where
            'life0: 'async_trait,
            'life1: 'async_trait,
            Self: 'async_trait,
        {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let allowed = self.allow.load(Ordering::SeqCst);
            Box::pin(async move { Ok(allowed) })
        }
    }

    let server = TestServer::start().await;
    let tmp = TempDir::new().unwrap();
    let alice_data = tmp.path().join("alice-data");
    let alice_repo = tmp.path().join("alice-repo");
    let reader_data = tmp.path().join("reader-data");
    let reader_repo = tmp.path().join("reader-repo");
    std::fs::create_dir_all(&alice_repo).unwrap();

    let gate = Arc::new(CountingGate {
        allow: AtomicBool::new(true),
        calls: AtomicUsize::new(0),
    });
    let alice_vault = Arc::new(MemoryVault::new());
    let alice = DesktopBackend::new(
        &alice_data,
        Arc::clone(&alice_vault) as Arc<dyn SecretVault>,
        Arc::clone(&gate) as Arc<dyn HumanApprovalGate>,
    );

    alice.init_identity(&server.url, None).await.unwrap();
    let ws = alice
        .init_repo(
            &alice_repo,
            "StrictRepo",
            RepoPolicy {
                social_history: SocialHistoryPolicy::Full,
                code_history: CodeHistoryPolicy::Full,
                strict_human_presence: true,
            },
        )
        .await
        .unwrap();
    let repo_id = ws.repo_id;

    // Seed initial commit (approved once).
    std::fs::write(alice_repo.join("app.txt"), "v1\n").unwrap();
    let first = alice
        .commit_and_push(
            repo_id,
            "initial",
            "Alice",
            "alice@example.invalid",
            None,
            None,
        )
        .await
        .unwrap();
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1);

    // Deny approval with dirty worktree -> error AND HEAD untouched (no orphan local commit).
    std::fs::write(alice_repo.join("app.txt"), "v2-denied\n").unwrap();
    gate.allow.store(false, Ordering::SeqCst);
    let denied_err = alice
        .commit_and_push(
            repo_id,
            "should not commit",
            "Alice",
            "alice@example.invalid",
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        denied_err,
        DesktopBackendError::Core(CoreError::ApprovalDenied)
    ));
    assert_eq!(gate.calls.load(Ordering::SeqCst), 2);
    let status_after_deny = alice.get_repo_status(repo_id).unwrap();
    assert_eq!(
        status_after_deny.head_oid.as_deref(),
        Some(first.commit_oid.as_str())
    );
    assert_eq!(status_after_deny.modified, vec!["app.txt"]);

    // Re-allow approval -> commits and pushes cleanly with exactly one additional prompt.
    gate.allow.store(true, Ordering::SeqCst);
    let second = alice
        .commit_and_push(
            repo_id,
            "second",
            "Alice",
            "alice@example.invalid",
            None,
            None,
        )
        .await
        .unwrap();
    assert_ne!(second.commit_oid, first.commit_oid);
    assert_eq!(gate.calls.load(Ordering::SeqCst), 3);

    // ReadOnly member attempting commit_and_push with dirty worktree -> Forbidden AND HEAD unchanged.
    let (reader, _rv) = make_backend(reader_data);
    reader.init_identity(&server.url, None).await.unwrap();
    let reader_invite = reader.export_invite_bundle(None).unwrap();
    alice
        .invite_member(repo_id, &reader_invite, Role::ReadOnly)
        .await
        .unwrap();
    reader.clone_repo(repo_id, &reader_repo).await.unwrap();
    std::fs::write(reader_repo.join("app.txt"), "v3-readonly\n").unwrap();
    let ro_err = reader
        .commit_and_push(
            repo_id,
            "readonly edit",
            "Reader",
            "reader@example.invalid",
            None,
            None,
        )
        .await
        .unwrap_err();
    assert!(matches!(
        ro_err,
        DesktopBackendError::Core(CoreError::Sync(SyncError::Forbidden))
    ));
    let ro_status = reader.get_repo_status(repo_id).unwrap();
    assert_eq!(
        ro_status.head_oid.as_deref(),
        Some(second.commit_oid.as_str())
    );
    assert_eq!(ro_status.modified, vec!["app.txt"]);
}

#[tokio::test]
async fn get_overview_and_search_palette_skip_corrupt_repos() {
    let server = TestServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (alice, _av) = make_backend(tmp.path().join("alice-data"));
    let healthy_repo = tmp.path().join("healthy-repo");
    let corrupt_repo = tmp.path().join("corrupt-repo");
    let empty_epoch_repo = tmp.path().join("empty-epoch-repo");
    std::fs::create_dir_all(&healthy_repo).unwrap();
    std::fs::create_dir_all(&corrupt_repo).unwrap();
    std::fs::create_dir_all(&empty_epoch_repo).unwrap();

    alice.init_identity(&server.url, None).await.unwrap();
    let healthy = alice
        .init_repo(&healthy_repo, "HealthyRepo", default_full_policy())
        .await
        .unwrap();
    let corrupt = alice
        .init_repo(&corrupt_repo, "CorruptRepo", default_full_policy())
        .await
        .unwrap();
    let empty_ep = alice
        .init_repo(&empty_epoch_repo, "EmptyEpochRepo", default_full_policy())
        .await
        .unwrap();

    // Corrupt Repo B's repo.bin with invalid bytes and clear Repo C's epochs.
    std::fs::write(
        corrupt_repo.join(".netground").join("repo.bin"),
        b"not-a-valid-repo-bin",
    )
    .unwrap();
    let mut empty_state = load_repo_state(&empty_epoch_repo).unwrap();
    empty_state.epochs.clear();
    save_repo_state(&empty_epoch_repo, &empty_state).unwrap();

    let overview = alice.get_overview().await.unwrap();
    assert_eq!(overview.workspaces.len(), 1);
    assert_eq!(overview.workspaces[0].repo_id, healthy.repo_id);

    let all_items = alice.search_palette("").await.unwrap();
    assert!(all_items
        .iter()
        .any(|i| i.kind == "repo" && i.repo_id == healthy.repo_id));
    assert!(!all_items
        .iter()
        .any(|i| i.repo_id == corrupt.repo_id || i.repo_id == empty_ep.repo_id));

    let healthy_hits = alice.search_palette("healthy").await.unwrap();
    assert!(healthy_hits
        .iter()
        .any(|i| i.kind == "repo" && i.repo_id == healthy.repo_id));
}

#[tokio::test]
async fn get_commit_diff_handles_root_and_non_root_commits() {
    let server = TestServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (alice, _av) = make_backend(tmp.path().join("alice-data"));
    let repo_dir = tmp.path().join("diff-repo");
    std::fs::create_dir_all(&repo_dir).unwrap();

    alice.init_identity(&server.url, None).await.unwrap();
    let ws = alice
        .init_repo(&repo_dir, "DiffRepo", default_full_policy())
        .await
        .unwrap();
    let repo_id = ws.repo_id;

    std::fs::write(repo_dir.join("hello.txt"), "first line\n").unwrap();
    let root = alice
        .commit_and_push(
            repo_id,
            "root commit",
            "Alice",
            "alice@example.invalid",
            None,
            None,
        )
        .await
        .unwrap();

    std::fs::write(repo_dir.join("hello.txt"), "second line\n").unwrap();
    let second = alice
        .commit_and_push(
            repo_id,
            "second commit",
            "Alice",
            "alice@example.invalid",
            None,
            None,
        )
        .await
        .unwrap();

    let root_diff = alice.get_commit_diff(repo_id, &root.commit_oid).unwrap();
    assert!(root_diff.contains("--- /dev/null\n+++ b/hello.txt\n"));
    assert!(root_diff.contains("+first line\n"));
    assert!(!root_diff.contains("-second line"));

    let second_diff = alice.get_commit_diff(repo_id, &second.commit_oid).unwrap();
    assert!(second_diff.contains("-first line\n+second line\n"));
}

#[tokio::test]
async fn server_url_enforces_https_for_non_loopback_unless_config_opts_in() {
    let tmp = TempDir::new().unwrap();
    let (backend, _vault) = make_backend(tmp.path().join("desktop-data"));

    // Loopback http:// and remote https:// succeed by default.
    assert_eq!(
        backend.set_server_url("http://127.0.0.1:8443/").unwrap(),
        "http://127.0.0.1:8443"
    );
    assert_eq!(
        backend.set_server_url("http://localhost:8443/").unwrap(),
        "http://localhost:8443"
    );
    assert_eq!(
        backend.set_server_url("http://[::1]:8443/").unwrap(),
        "http://[::1]:8443"
    );
    assert_eq!(
        backend.set_server_url("https://sync.team.dev/").unwrap(),
        "https://sync.team.dev"
    );

    // Remote http:// and spoofing patterns fail closed by default.
    for rejected in [
        "http://sync.team.dev",
        "http://192.168.1.50:8443",
        "http://0.0.0.0:8443",
        "http://127.0.0.1.evil.com:8443",
        "http://localhost@evil.com:8443",
        "https://sync.team.dev?a=1",
    ] {
        let err = backend.set_server_url(rejected).unwrap_err();
        assert!(
            matches!(err, DesktopBackendError::InvalidServerUrl(_)),
            "expected InvalidServerUrl for {rejected:?}, got {err:?}"
        );
    }

    let init_err = backend
        .init_identity("http://192.168.1.50:8443", None)
        .await
        .unwrap_err();
    assert!(
        matches!(init_err, DesktopBackendError::InvalidServerUrl(ref msg) if msg.contains("https://")),
        "expected InvalidServerUrl requiring https://, got {init_err:?}"
    );

    // Unconfigured config.json containing a remote http:// URL fails closed.
    let cfg_path = backend.data_dir().join("config.json");
    std::fs::create_dir_all(backend.data_dir()).unwrap();
    std::fs::write(&cfg_path, r#"{"server_url":"http://192.168.1.50:8443"}"#).unwrap();
    assert!(matches!(
        backend.server_url(),
        Err(DesktopBackendError::InvalidServerUrl(_))
    ));
    assert_eq!(ng_desktop::read_server_config(backend.data_dir()), None);

    // Explicit allow_insecure_http: true in config.json opts in cleanly.
    std::fs::write(
        &cfg_path,
        r#"{"server_url":"http://192.168.1.50:8443/","allow_insecure_http":true}"#,
    )
    .unwrap();
    assert_eq!(
        backend.server_url().unwrap().as_deref(),
        Some("http://192.168.1.50:8443")
    );
    assert_eq!(
        ng_desktop::read_server_config(backend.data_dir()),
        Some(("http://192.168.1.50:8443".to_owned(), true))
    );

    // Re-saving the exact same opted-in remote http:// URL preserves allow_insecure_http: true.
    assert_eq!(
        backend.set_server_url("http://192.168.1.50:8443/").unwrap(),
        "http://192.168.1.50:8443"
    );
    let same_cfg: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
    assert_eq!(same_cfg["allow_insecure_http"], true);

    // Opt-in MUST NOT be inherited by a different remote http:// host.
    let diff_set_err = backend
        .set_server_url("http://192.168.1.99:8443")
        .unwrap_err();
    assert!(
        matches!(diff_set_err, DesktopBackendError::InvalidServerUrl(ref msg) if msg.contains("https://")),
        "expected InvalidServerUrl for different remote http host, got {diff_set_err:?}"
    );
    let diff_init_err = backend
        .init_identity("http://192.168.1.99:8443", None)
        .await
        .unwrap_err();
    assert!(
        matches!(diff_init_err, DesktopBackendError::InvalidServerUrl(ref msg) if msg.contains("https://")),
        "expected InvalidServerUrl on init_identity for different remote http host, got {diff_init_err:?}"
    );

    // Switching to https:// clears allow_insecure_http from config.json.
    assert_eq!(
        backend.set_server_url("https://sync.team.dev/").unwrap(),
        "https://sync.team.dev"
    );
    let https_cfg: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&cfg_path).unwrap()).unwrap();
    assert!(
        https_cfg.get("allow_insecure_http").is_none(),
        "expected allow_insecure_http to be cleared after switching to https://, got {https_cfg}"
    );
    assert_eq!(
        ng_desktop::read_server_config(backend.data_dir()),
        Some(("https://sync.team.dev".to_owned(), false))
    );

    // Switching back to the previously opted-in remote http:// URL is now rejected.
    assert!(matches!(
        backend.set_server_url("http://192.168.1.50:8443"),
        Err(DesktopBackendError::InvalidServerUrl(_))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_desktop_backends_sync_without_server_and_shutdown_with_live_clone() {
    let temp = TempDir::new().unwrap();
    let (alice, alice_vault) = make_backend(temp.path().join("alice-state"));
    let (bob, _) = make_backend(temp.path().join("bob-state"));
    let alice = Arc::new(alice.with_p2p_loopback());
    let bob = Arc::new(bob.with_p2p_loopback());
    let alice_path = temp.path().join("alice");
    let bob_path = temp.path().join("bob");
    alice.init_identity_p2p().await.unwrap();
    bob.init_identity_p2p().await.unwrap();
    let repo = alice
        .init_repo_p2p(&alice_path, "local team", default_full_policy())
        .await
        .unwrap();
    let bundle = temp.path().join("bob.json");
    bob.export_invite_bundle(Some(&bundle)).unwrap();
    alice
        .invite_member(
            repo.repo_id,
            &std::fs::read_to_string(&bundle).unwrap(),
            Role::Member,
        )
        .await
        .unwrap();
    std::fs::write(alice_path.join("example.txt"), b"encrypted example").unwrap();
    alice
        .commit_and_push(
            repo.repo_id,
            "example",
            "Alice",
            "alice@example.test",
            None,
            None,
        )
        .await
        .unwrap();
    let ticket = alice.get_repo_p2p_ticket(repo.repo_id, None).await.unwrap();
    bob.clone_repo_p2p(&ticket, &bob_path).await.unwrap();
    assert_eq!(
        std::fs::read(bob_path.join("example.txt")).unwrap(),
        b"encrypted example"
    );
    assert_eq!(
        bob.get_overview().await.unwrap().workspaces[0].sync_mode,
        ng_core::RepoSyncMode::P2p
    );
    assert!(alice.server_url().unwrap().is_none());
    assert!(bob.server_url().unwrap().is_none());
    let unrelated_path = temp.path().join("unrelated");
    let unrelated = bob
        .init_repo_p2p(&unrelated_path, "unrelated", default_full_policy())
        .await
        .unwrap();
    let unrelated_ticket = bob
        .get_repo_p2p_ticket(unrelated.repo_id, None)
        .await
        .unwrap();
    let mut unrelated_ticket = ng_p2p::PeerTicketPayload::decode(&unrelated_ticket).unwrap();
    unrelated_ticket.addr = ng_p2p::PeerTicketPayload::decode(&ticket).unwrap().addr;
    bob.add_p2p_peer(unrelated.repo_id, &unrelated_ticket.encode().unwrap())
        .await
        .unwrap();
    assert!(bob
        .sync_p2p_repo(unrelated.repo_id)
        .await
        .unwrap_err()
        .to_string()
        .contains("denied"));
    assert!(alice
        .init_identity("http://127.0.0.1:1", None)
        .await
        .unwrap_err()
        .to_string()
        .contains("separate profile"));
    bob.send_channel_message(repo.repo_id, "genel", "sunucusuz selam")
        .await
        .unwrap();
    let mut events = alice.subscribe_p2p_events().await.unwrap();
    bob.sync_p2p_repo(repo.repo_id).await.unwrap();
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(5), events.recv())
            .await
            .unwrap()
            .is_ok()
    );
    assert!(alice
        .read_channel_messages(repo.repo_id, Some("genel"))
        .await
        .unwrap()
        .iter()
        .any(|m| m.message == "sunucusuz selam"));
    verify_profile_exchange(&alice, &bob, repo.repo_id, "Deniz_42").await;
    // Bob publishes an independent worktree edit. Alice keeps the peer ref
    // separate until an explicit, safe pull advances her working tree.
    std::fs::write(bob_path.join("reply.txt"), b"from Bob").unwrap();
    bob.commit_and_push(repo.repo_id, "reply", "Bob", "bob@example.test", None, None)
        .await
        .unwrap();
    let fetch = alice.fetch_repo(repo.repo_id).await.unwrap();
    let bob_ref = fetch
        .remote_refs
        .iter()
        .find(|name| {
            name.starts_with("refs/remotes/p2p/")
                && alice
                    .get_commit_history(repo.repo_id, Some(name), 1)
                    .is_ok_and(|log| {
                        log.first()
                            .is_some_and(|commit| commit.message_summary == "reply")
                    })
        })
        .expect("Bob's verified remote ref");
    alice
        .pull_repo_ref(repo.repo_id, Some(bob_ref))
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(alice_path.join("reply.txt")).unwrap(),
        b"from Bob"
    );
    assert!(
        alice
            .get_crypto_proof_for_repo(repo.repo_id, None)
            .await
            .unwrap()
            .verified
    );
    verify_member_role_changes(&alice, &bob, repo.repo_id).await;
    verify_task_labels(&alice, &bob, &alice_vault, repo.repo_id).await;

    let bridge = Arc::new(DesktopApprovalBridge::start(alice.data_dir()).unwrap());
    let (shutdown, _) = tokio::sync::watch::channel(false);
    let state = ng_desktop::AppState::new(Arc::clone(&alice), Arc::clone(&bridge), shutdown);
    state.shutdown_async().await;
    assert!(!alice.data_dir().join(DESKTOP_APPROVAL_FILE).exists());
    assert!(alice.get_repo_p2p_ticket(repo.repo_id, None).await.is_err());
    let probe_store = ng_p2p::P2pRepoStore::open(
        &temp.path().join("probe"),
        ng_p2p::PinningPolicy::open_with_quota(),
    )
    .await
    .unwrap();
    let probe = ng_p2p::P2pNode::start(ng_p2p::P2pNodeConfig::loopback(), probe_store)
        .await
        .unwrap();
    let old_ticket = ng_p2p::PeerTicketPayload::decode(&ticket).unwrap();
    assert!(!matches!(
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            probe.sync_repo_with_peer(&old_ticket)
        )
        .await,
        Ok(Ok(()))
    ));
    probe.shutdown().await.unwrap();
    bob.shutdown_p2p().await.unwrap();
}

async fn verify_member_role_changes(
    alice: &DesktopBackend,
    bob: &DesktopBackend,
    repo_id: uuid::Uuid,
) {
    let members = alice.list_repo_members(repo_id).unwrap();
    let administrator = members.iter().find(|member| member.is_self).unwrap();
    let teammate = members.iter().find(|member| !member.is_self).unwrap();
    let target = &teammate.user_pubkey_hash;
    assert!(alice
        .set_member_role(repo_id, &administrator.user_pubkey_hash, Role::ReadOnly)
        .await
        .unwrap_err()
        .to_string()
        .contains("en az bir yönetici"));
    assert!(bob
        .set_member_role(repo_id, target, Role::Admin)
        .await
        .is_err());
    let downgraded_epoch = alice
        .set_member_role(repo_id, target, Role::ReadOnly)
        .await
        .unwrap();
    bob.fetch_repo(repo_id).await.unwrap();
    let updated = bob
        .list_repo_members(repo_id)
        .unwrap()
        .into_iter()
        .find(|member| member.is_self)
        .unwrap();
    assert_eq!(updated.role, "ReadOnly");
    assert_eq!(updated.member_tag, teammate.member_tag);
    assert_eq!(updated.confirmed_profile, teammate.confirmed_profile);
    assert_eq!(updated.last_role_change_epoch, Some(downgraded_epoch));
    assert!(bob
        .send_channel_message(repo_id, "genel", "read-only cannot post")
        .await
        .is_err());
    assert!(!bob
        .read_channel_messages(repo_id, None)
        .await
        .unwrap()
        .is_empty());
    assert_eq!(
        alice
            .set_member_role(repo_id, target, Role::ReadOnly)
            .await
            .unwrap(),
        downgraded_epoch
    );
    assert!(
        alice
            .set_member_role(repo_id, target, Role::Member)
            .await
            .unwrap()
            > downgraded_epoch
    );
    bob.fetch_repo(repo_id).await.unwrap();
    bob.send_channel_message(repo_id, "genel", "restored publication permission")
        .await
        .unwrap();
    if bob.server_url().unwrap().is_none() {
        let sync = bob.sync_p2p_repo(repo_id).await.unwrap();
        assert!(sync.warnings.is_empty(), "{:?}", sync.warnings);
    }

    let message = alice
        .read_channel_messages(repo_id, Some("genel"))
        .await
        .unwrap()
        .into_iter()
        .find(|message| message.kind == "chat_note")
        .unwrap();
    assert!(bob
        .set_chat_message_hidden(repo_id, &message.message_id, true)
        .await
        .is_err());
    alice
        .set_member_role(repo_id, target, Role::Moderator)
        .await
        .unwrap();
    bob.fetch_repo(repo_id).await.unwrap();
    assert!(bob
        .set_member_role(repo_id, target, Role::Admin)
        .await
        .is_err());
    bob.send_channel_message(repo_id, "genel", "moderator can publish")
        .await
        .unwrap();
    assert!(bob
        .update_task_labels(
            repo_id,
            ng_social::TaskLabelChange::Create {
                id: uuid::Uuid::new_v4(),
                name: "admin only".into(),
            },
        )
        .await
        .is_err());
    bob.set_chat_message_hidden(repo_id, &message.message_id, true)
        .await
        .unwrap();
    let local = bob
        .read_channel_messages(repo_id, Some("genel"))
        .await
        .unwrap();
    assert!(local
        .iter()
        .any(|item| item.message_id == message.message_id && item.hidden));
    if bob.server_url().unwrap().is_none() {
        let sync = bob.sync_p2p_repo(repo_id).await.unwrap();
        assert!(sync.warnings.is_empty(), "{:?}", sync.warnings);
    }
    alice.fetch_repo(repo_id).await.unwrap();
    let hidden = alice
        .read_channel_messages(repo_id, Some("genel"))
        .await
        .unwrap()
        .into_iter()
        .find(|item| item.message_id == message.message_id)
        .unwrap();
    assert!(hidden.hidden);
    assert!(hidden.message.is_empty());
    assert_eq!(hidden.author_pubkey_hash, message.author_pubkey_hash);

    alice
        .set_chat_message_hidden(repo_id, &message.message_id, false)
        .await
        .unwrap();
    alice
        .set_member_role(repo_id, target, Role::Member)
        .await
        .unwrap();
    assert!(bob
        .set_chat_message_hidden(repo_id, &message.message_id, true)
        .await
        .is_err());
    bob.fetch_repo(repo_id).await.unwrap();
    let visible = bob
        .read_channel_messages(repo_id, Some("genel"))
        .await
        .unwrap()
        .into_iter()
        .find(|item| item.message_id == message.message_id)
        .unwrap();
    assert!(!visible.hidden);
    assert_eq!(visible.message, message.message);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_channel_restore_rejects_legacy_collision_and_survives_restart() {
    let temp = TempDir::new().unwrap();
    let data = temp.path().join("owner");
    let (owner, vault) = make_backend(data.clone());
    let owner = owner.with_p2p_loopback();
    owner.init_identity_p2p().await.unwrap();
    let id = owner
        .init_repo_p2p(&temp.path().join("repo"), "設計", default_full_policy())
        .await
        .unwrap()
        .repo_id;
    let unicode = owner
        .update_chat_channel(id, None, Some("Çizim Ekibi 設計"), false)
        .await
        .unwrap();
    assert_eq!(unicode.name, "Çizim Ekibi 設計");
    assert!(unicode.id.is_ascii());
    assert!(owner
        .update_chat_channel(id, None, Some("C\u{327}izim Ekibi 設計"), false)
        .await
        .is_err());
    assert!(owner
        .update_chat_channel(id, None, Some("gizli\u{202e}metin"), false)
        .await
        .is_err());
    owner
        .send_channel_message(id, "original", "最初のメッセージ")
        .await
        .unwrap();
    owner
        .update_chat_channel(id, Some("original"), Some("design"), false)
        .await
        .unwrap();
    owner
        .update_chat_channel(id, Some("original"), None, true)
        .await
        .unwrap();
    // A legacy message can introduce a different ID with the same display name.
    owner
        .send_channel_message(id, "design", "另一条消息")
        .await
        .unwrap();
    let error = owner
        .restore_chat_channel(id, "original")
        .await
        .unwrap_err();
    assert!(error
        .to_string()
        .contains("Bu kanal adı zaten kullanılıyor."));
    assert!(owner
        .send_channel_message(id, "original", "blocked")
        .await
        .is_err());
    owner
        .update_chat_channel(id, Some("design"), Some("other"), false)
        .await
        .unwrap();
    owner.restore_chat_channel(id, "original").await.unwrap();
    owner.shutdown_p2p().await.unwrap();
    drop(owner);

    let reopened = DesktopBackend::new(data, vault, Arc::new(AllowAllGate)).with_p2p_loopback();
    let channels = reopened.list_channels(id).await.unwrap();
    for (key, name, body) in [
        ("original", "design", "最初のメッセージ"),
        ("design", "other", "另一条消息"),
    ] {
        assert!(channels
            .iter()
            .any(|ch| ch.id == key && ch.name == name && !ch.archived));
        let messages = reopened.read_channel_messages(id, Some(key)).await.unwrap();
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].message, body);
    }
    reopened.shutdown_p2p().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn chat_channels_sync_keep_history_and_permissions_in_p2p() {
    let temp = TempDir::new().unwrap();
    let (alice, alice_vault) = make_backend(temp.path().join("alice-state"));
    let (bob, _) = make_backend(temp.path().join("bob-state"));
    let alice = alice.with_p2p_loopback();
    let bob = bob.with_p2p_loopback();
    alice.init_identity_p2p().await.unwrap();
    bob.init_identity_p2p().await.unwrap();
    let mut policy = default_full_policy();
    policy.social_history = SocialHistoryPolicy::FromJoin;
    let repo = alice
        .init_repo_p2p(&temp.path().join("alice"), "Channels", policy)
        .await
        .unwrap();
    let bundle = temp.path().join("bob.json");
    bob.export_invite_bundle(Some(&bundle)).unwrap();
    alice
        .invite_member(
            repo.repo_id,
            &std::fs::read_to_string(&bundle).unwrap(),
            Role::Member,
        )
        .await
        .unwrap();
    let ticket = alice.get_repo_p2p_ticket(repo.repo_id, None).await.unwrap();
    bob.clone_repo_p2p(&ticket, &temp.path().join("bob"))
        .await
        .unwrap();
    // Run the two-device role matrix as its own task, outside the backup and
    // recovery future's large debug stack frame on Windows.
    let id = repo.repo_id;
    let alice = tokio::spawn(async move {
        Box::pin(verify_chat_channels(&alice, &bob, id)).await;
        bob.shutdown_p2p().await.unwrap();
        alice
    })
    .await
    .unwrap();

    // A recovered owner keeps the original history, independently of the
    // narrower FromJoin view checked below for a newly invited member.
    let kit = temp.path().join("owner.recovery");
    let archive = temp.path().join("channels.ngbak");
    let passphrase = "channel-backup-test-passphrase";
    alice.export_recovery_kit(passphrase, &kit).unwrap();
    alice
        .export_cold_backup(repo.repo_id, &archive)
        .await
        .unwrap();
    let recovered = DesktopBackend::new(
        temp.path().join("recovered-state"),
        alice_vault,
        Arc::new(AllowAllGate),
    )
    .with_p2p_loopback();
    recovered
        .restore_cold_backup(&archive, &kit, passphrase, &temp.path().join("restored"))
        .await
        .unwrap();
    let channels = recovered.list_channels(repo.repo_id).await.unwrap();
    assert!(channels
        .iter()
        .any(|ch| ch.id == "bos-kanal" && !ch.archived && ch.message_count == 0));
    assert!(channels.iter().any(|ch| ch.id == "eski-kanal"
        && ch.name == "yeni-ad"
        && ch.archived
        && ch.message_count == 1));
    let history = recovered
        .read_channel_messages(repo.repo_id, Some("eski-kanal"))
        .await
        .unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0].message, "legacy chat");
    assert!(recovered
        .send_channel_message(repo.repo_id, "eski-kanal", "blocked after restore")
        .await
        .is_err());
    recovered
        .restore_chat_channel(repo.repo_id, "eski-kanal")
        .await
        .unwrap();
    recovered
        .send_channel_message(repo.repo_id, "eski-kanal", "再開 • 你好")
        .await
        .unwrap();
    let reopened = recovered
        .read_channel_messages(repo.repo_id, Some("eski-kanal"))
        .await
        .unwrap();
    assert_eq!(reopened.len(), 2);
    assert_eq!(reopened[0].message_id, history[0].message_id);
    assert_eq!(reopened[1].message, "再開 • 你好");
    recovered.shutdown_p2p().await.unwrap();

    Box::pin(verify_from_join(&alice, repo.repo_id, &temp)).await;
    alice.shutdown_p2p().await.unwrap();
}

async fn verify_from_join(alice: &DesktopBackend, repo_id: uuid::Uuid, temp: &TempDir) {
    alice
        .send_channel_message(repo_id, "genel", "before join")
        .await
        .unwrap();
    let prior = alice
        .read_channel_messages(repo_id, Some("genel"))
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.message == "before join")
        .unwrap();
    let (new_member, _) = make_backend(temp.path().join("new-state"));
    let new_member = new_member.with_p2p_loopback();
    new_member.init_identity_p2p().await.unwrap();
    let bundle = temp.path().join("new.json");
    new_member.export_invite_bundle(Some(&bundle)).unwrap();
    alice
        .invite_member(
            repo_id,
            &std::fs::read_to_string(&bundle).unwrap(),
            Role::Member,
        )
        .await
        .unwrap();
    alice
        .reply_to_message(repo_id, "genel", "after join", &prior.message_id)
        .await
        .unwrap();
    assert!(alice
        .revise_message(
            repo_id,
            "genel",
            &prior.message_id,
            0,
            Some("do not republish")
        )
        .await
        .is_err());
    let ticket = alice.get_repo_p2p_ticket(repo_id, None).await.unwrap();
    new_member
        .clone_repo_p2p(&ticket, &temp.path().join("new"))
        .await
        .unwrap();
    let partial = new_member
        .read_channel_messages(repo_id, Some("genel"))
        .await
        .unwrap();
    assert!(partial
        .iter()
        .any(|m| m.message == "after join" && m.is_reply && m.reply_to.is_none()));
    assert!(partial.iter().all(|m| m.message != "before join"));
    assert!(new_member
        .reply_to_message(repo_id, "genel", "pre-join", &prior.message_id)
        .await
        .is_err());
    let channels = new_member.list_channels(repo_id).await.unwrap();
    assert!(channels
        .iter()
        .any(|ch| ch.id == "bos-kanal" && !ch.archived));
    assert!(channels.iter().any(|ch| ch.id == "eski-kanal"
        && ch.name == "yeni-ad"
        && ch.archived
        && ch.message_count == 0));
    assert!(new_member
        .read_channel_messages(repo_id, Some("eski-kanal"))
        .await
        .unwrap()
        .is_empty());
    new_member.shutdown_p2p().await.unwrap();
}

async fn verify_author_actions(
    alice: &DesktopBackend,
    bob: &DesktopBackend,
    repo_id: uuid::Uuid,
    target: &str,
) -> String {
    assert!(bob
        .revise_message(repo_id, "eski-kanal", target, 0, None)
        .await
        .is_err());
    bob.reply_to_message(repo_id, "genel", "test", &"0".repeat(64))
        .await
        .unwrap_err();
    assert!(
        Box::pin(bob.set_message_mark(repo_id, "eski-kanal", target, "pin", true))
            .await
            .is_err()
    );
    Box::pin(bob.set_message_mark(repo_id, "eski-kanal", target, "🎉", true))
        .await
        .unwrap();
    bob.send_channel_message(repo_id, "genel", "author test")
        .await
        .unwrap();
    let own = bob
        .read_channel_messages(repo_id, Some("genel"))
        .await
        .unwrap()
        .into_iter()
        .find(|m| m.message == "author test")
        .unwrap();
    bob.revise_message(repo_id, "genel", &own.message_id, 0, Some("member edit"))
        .await
        .unwrap();
    if bob.server_url().unwrap().is_none() {
        bob.sync_p2p_repo(repo_id).await.unwrap();
    }
    alice.fetch_repo(repo_id).await.unwrap();
    assert!(alice
        .read_channel_messages(repo_id, Some("genel"))
        .await
        .unwrap()
        .iter()
        .any(|m| m.message == "member edit" && !m.can_edit));
    assert!(alice
        .revise_message(repo_id, "genel", &own.message_id, 1, None)
        .await
        .is_err());
    own.message_id
}

async fn verify_chat_channels(alice: &DesktopBackend, bob: &DesktopBackend, repo_id: uuid::Uuid) {
    let details = ng_desktop::backend::ChannelDetails {
        topic: "Kalite kontrol ✨".into(),
        category: "Ürün".into(),
        position: 7,
    };
    let member = alice
        .list_repo_members(repo_id)
        .unwrap()
        .into_iter()
        .find(|member| !member.is_self)
        .unwrap()
        .user_pubkey_hash;
    let self_role = bob
        .list_repo_members(repo_id)
        .unwrap()
        .into_iter()
        .find(|entry| entry.is_self)
        .unwrap()
        .role;
    if self_role != "Member" {
        alice
            .set_member_role(repo_id, &member, Role::Member)
            .await
            .unwrap();
        bob.fetch_repo(repo_id).await.unwrap();
    }
    assert!(bob
        .update_chat_channel(repo_id, None, Some("member-test"), false)
        .await
        .is_err());
    assert!(bob
        .edit_channel_details(repo_id, None, "Yetkisiz", details.clone())
        .await
        .is_err());
    alice
        .edit_channel_details(repo_id, None, "Çizim 設計", details.clone())
        .await
        .unwrap();
    alice
        .send_channel_message(repo_id, "eski-kanal", "legacy chat")
        .await
        .unwrap();
    alice
        .update_chat_channel(repo_id, None, Some("bos-kanal"), false)
        .await
        .unwrap();
    alice
        .update_chat_channel(repo_id, Some("eski-kanal"), Some("yeni-ad"), false)
        .await
        .unwrap();
    bob.fetch_repo(repo_id).await.unwrap();
    let channels = bob.list_channels(repo_id).await.unwrap();
    let design = channels.iter().find(|ch| ch.name == "Çizim 設計").unwrap();
    assert_eq!(design.details, details);
    assert!(channels
        .iter()
        .any(|ch| ch.id == "bos-kanal" && ch.message_count == 0));
    assert!(channels
        .iter()
        .any(|ch| ch.id == "eski-kanal" && ch.name == "yeni-ad" && ch.message_count == 1));
    let first = bob
        .read_channel_messages(repo_id, Some("eski-kanal"))
        .await
        .unwrap();
    assert_eq!(first[0].message, "legacy chat");
    let target = &first[0].message_id;
    let own = Box::pin(verify_author_actions(alice, bob, repo_id, target)).await;
    assert!(bob
        .search_palette("yeni-ad")
        .await
        .unwrap()
        .iter()
        .any(|item| item.title == "#yeni-ad" && item.target == "eski-kanal"));
    alice
        .update_chat_channel(repo_id, Some("bos-kanal"), None, true)
        .await
        .unwrap();
    for role in [Role::Member, Role::ReadOnly] {
        if role == Role::ReadOnly {
            alice.set_member_role(repo_id, &member, role).await.unwrap();
        }
        bob.fetch_repo(repo_id).await.unwrap();
        if role == Role::ReadOnly {
            assert!(
                Box::pin(bob.set_message_mark(repo_id, "eski-kanal", target, "🎉", false))
                    .await
                    .is_err()
            );
            assert!(
                Box::pin(bob.set_message_mark(repo_id, "eski-kanal", target, "pin", true))
                    .await
                    .is_err()
            );
            assert!(bob
                .edit_channel_details(repo_id, Some(&design.id), "Denied", details.clone())
                .await
                .is_err());
            assert!(bob
                .revise_message(repo_id, "genel", &own, 1, None)
                .await
                .is_err());
            assert!(bob
                .reply_to_message(repo_id, "eski-kanal", "test", target)
                .await
                .is_err());
        }
        assert!(bob
            .list_channels(repo_id)
            .await
            .unwrap()
            .iter()
            .any(|ch| ch.id == "bos-kanal" && ch.archived));
        assert!(bob
            .restore_chat_channel(repo_id, "bos-kanal")
            .await
            .is_err());
    }
    alice
        .restore_chat_channel(repo_id, "bos-kanal")
        .await
        .unwrap();
    for id in ["genel", "sistem-olaylari", "bos-kanal", "unknown-channel"] {
        assert!(alice.restore_chat_channel(repo_id, id).await.is_err());
    }
    alice
        .set_member_role(repo_id, &member, Role::Moderator)
        .await
        .unwrap();
    bob.fetch_repo(repo_id).await.unwrap();
    Box::pin(bob.set_message_mark(repo_id, "eski-kanal", target, "pin", true))
        .await
        .unwrap();
    bob.edit_channel_details(
        repo_id,
        Some(&design.id),
        "Görsel Sanatlar",
        details.clone(),
    )
    .await
    .unwrap();
    bob.update_chat_channel(repo_id, Some("eski-kanal"), None, true)
        .await
        .unwrap();
    if bob.server_url().unwrap().is_none() {
        bob.sync_p2p_repo(repo_id).await.unwrap();
    }
    alice.fetch_repo(repo_id).await.unwrap();
    assert!(alice
        .list_channels(repo_id)
        .await
        .unwrap()
        .iter()
        .any(|ch| ch.id == design.id && ch.name == "Görsel Sanatlar" && ch.details == details));
    assert!(alice
        .list_channels(repo_id)
        .await
        .unwrap()
        .iter()
        .any(|ch| ch.id == "eski-kanal" && ch.name == "yeni-ad" && ch.archived));
    assert!(alice
        .send_channel_message(repo_id, "eski-kanal", "archive write")
        .await
        .is_err());
    let after = alice
        .read_channel_messages(repo_id, Some("eski-kanal"))
        .await
        .unwrap();
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].message_id, first[0].message_id);
    assert!(after[0].marks.pinned);
    assert_eq!(after[0].marks.reactions.get("🎉"), Some(&1));
    assert!(after[0].marks.mine.is_empty());
    assert!(
        Box::pin(alice.set_message_mark(repo_id, "eski-kanal", target, "pin", false))
            .await
            .is_err()
    );
    assert!(alice
        .update_chat_channel(repo_id, None, Some("yeni-ad"), false)
        .await
        .is_err());
    assert!(alice
        .update_chat_channel(repo_id, Some("eski-kanal"), Some("stale"), false)
        .await
        .is_err());
    assert!(bob
        .revise_message(repo_id, "genel", &own, 1, None)
        .await
        .is_ok());
    let restored = bob
        .restore_chat_channel(repo_id, "eski-kanal")
        .await
        .unwrap();
    assert_eq!(restored.id, "eski-kanal");
    assert_eq!(restored.name, "yeni-ad");
    assert!(!restored.archived);
    if bob.server_url().unwrap().is_none() {
        bob.sync_p2p_repo(repo_id).await.unwrap();
    }
    alice.fetch_repo(repo_id).await.unwrap();
    assert!(alice
        .list_channels(repo_id)
        .await
        .unwrap()
        .contains(&restored));
    let reopened = alice
        .read_channel_messages(repo_id, Some("eski-kanal"))
        .await
        .unwrap();
    assert_eq!(reopened[0].message_id, first[0].message_id);
    alice
        .update_chat_channel(repo_id, Some("eski-kanal"), None, true)
        .await
        .unwrap();
    assert!(alice
        .update_chat_channel(repo_id, Some("genel"), None, true)
        .await
        .is_err());
}

async fn verify_task_labels(
    alice: &DesktopBackend,
    bob: &DesktopBackend,
    alice_vault: &Arc<MemoryVault>,
    repo_id: uuid::Uuid,
) {
    use ng_social::TaskLabelChange;
    let teammate = alice
        .list_repo_members(repo_id)
        .unwrap()
        .into_iter()
        .find(|member| !member.is_self)
        .unwrap();
    let member = std::array::from_fn(|index| {
        u8::from_str_radix(&teammate.user_pubkey_hash[index * 2..index * 2 + 2], 16).unwrap()
    });
    let epoch = alice
        .set_member_role(repo_id, &teammate.user_pubkey_hash, Role::ReadOnly)
        .await
        .unwrap();
    bob.fetch_repo(repo_id).await.unwrap();
    let backend = uuid::Uuid::new_v4();
    let admin = uuid::Uuid::new_v4();
    for (id, name) in [(backend, "Backend"), (admin, "Yönetici")] {
        alice
            .update_task_labels(
                repo_id,
                TaskLabelChange::Create {
                    id,
                    name: name.into(),
                },
            )
            .await
            .unwrap();
        alice
            .update_task_labels(
                repo_id,
                TaskLabelChange::Assign {
                    id,
                    member,
                    assigned: true,
                },
            )
            .await
            .unwrap();
    }
    assert!(alice
        .update_task_labels(
            repo_id,
            TaskLabelChange::Create {
                id: uuid::Uuid::new_v4(),
                name: "backend".into(),
            }
        )
        .await
        .is_err());
    alice
        .update_task_labels(
            repo_id,
            TaskLabelChange::Rename {
                id: backend,
                name: "Platform".into(),
            },
        )
        .await
        .unwrap();
    bob.fetch_repo(repo_id).await.unwrap();
    let labels = bob.list_task_labels(repo_id).await.unwrap();
    assert_eq!(labels.len(), 2);
    let renamed = labels.iter().find(|label| label.id == backend).unwrap();
    assert_eq!(renamed.name, "Platform");
    assert_eq!(
        renamed.member_hashes.as_slice(),
        std::slice::from_ref(&teammate.user_pubkey_hash)
    );
    assert!(bob
        .update_task_labels(repo_id, TaskLabelChange::Delete { id: admin })
        .await
        .is_err());
    assert!(bob
        .send_channel_message(repo_id, "genel", "label granted no edit access")
        .await
        .is_err());
    let unchanged = bob
        .list_repo_members(repo_id)
        .unwrap()
        .into_iter()
        .find(|m| m.is_self)
        .unwrap();
    assert_eq!(unchanged.role, "ReadOnly");
    assert_eq!(unchanged.last_role_change_epoch, Some(epoch));
    alice
        .update_task_labels(repo_id, TaskLabelChange::Delete { id: backend })
        .await
        .unwrap();
    bob.fetch_repo(repo_id).await.unwrap();
    let labels = bob.list_task_labels(repo_id).await.unwrap();
    assert_eq!(labels.len(), 1);
    assert_eq!(labels[0].id, admin);

    let tmp = TempDir::new().unwrap();
    let archive = tmp.path().join("task-labels.ngbak");
    let kit = tmp.path().join("recovery");
    let restored = tmp.path().join("restored");
    let passphrase = "local-test-task-labels-recovery";
    alice.export_recovery_kit(passphrase, &kit).unwrap();
    alice.export_cold_backup(repo_id, &archive).await.unwrap();
    let recovered = DesktopBackend::new(
        tmp.path().join("recovered-profile"),
        alice_vault.clone(),
        Arc::new(AllowAllGate),
    )
    .with_p2p_loopback();
    recovered
        .restore_cold_backup(&archive, &kit, passphrase, &restored)
        .await
        .unwrap();
    assert_eq!(recovered.list_task_labels(repo_id).await.unwrap(), labels);
    recovered.shutdown_p2p().await.unwrap();
}

async fn verify_profile_exchange(
    alice: &DesktopBackend,
    bob: &DesktopBackend,
    repo_id: uuid::Uuid,
    requested: &str,
) {
    use ng_desktop::backend::MemberProfileExchange::{Confirm, Export, Import, Request};

    let original = bob
        .list_repo_members(repo_id)
        .unwrap()
        .into_iter()
        .find(|member| member.is_self)
        .unwrap();
    let invite = bob.export_invite_bundle(None).unwrap();
    let old_messages = alice.read_channel_messages(repo_id, None).await.unwrap();
    let authored = old_messages
        .iter()
        .find(|message| message.author_pubkey_hash == original.user_pubkey_hash)
        .expect("shared chat includes a message from the second device");

    alice
        .save_member_profile_draft(repo_id, "Deniz", &requested.to_uppercase())
        .unwrap();
    bob.save_member_profile_draft(repo_id, "Deniz", requested)
        .unwrap();
    let request = bob
        .exchange_member_profile(repo_id, Request)
        .unwrap()
        .unwrap();
    alice.exchange_member_profile(repo_id, Request).unwrap();
    assert!(alice
        .exchange_member_profile(repo_id, Confirm { code: request })
        .unwrap_err()
        .to_string()
        .contains("zaten kullanılıyor"));
    assert!(bob
        .list_repo_members(repo_id)
        .unwrap()
        .iter()
        .all(|member| member.confirmed_profile.is_none()));

    if bob.server_url().unwrap().is_some() {
        bob.fetch_repo(repo_id).await.unwrap();
    } else {
        bob.sync_p2p_repo(repo_id).await.unwrap();
    }
    alice.fetch_repo(repo_id).await.unwrap();
    bob.fetch_repo(repo_id).await.unwrap();
    let members = bob.list_repo_members(repo_id).unwrap();
    assert!(members.iter().any(|member| !member.is_self
        && member
            .confirmed_profile
            .as_ref()
            .is_some_and(|profile| { profile.requested_username == requested.to_lowercase() })));
    assert!(members
        .iter()
        .any(|member| member.is_self && member.confirmed_profile.is_none()));

    let snapshot = alice
        .exchange_member_profile(repo_id, Export)
        .unwrap()
        .unwrap();
    bob.exchange_member_profile(repo_id, Import { code: snapshot })
        .unwrap();
    bob.save_member_profile_draft(repo_id, "Deniz", "Deniz_2")
        .unwrap();
    let request = bob
        .exchange_member_profile(repo_id, Request)
        .unwrap()
        .unwrap();
    let snapshot = alice
        .exchange_member_profile(repo_id, Confirm { code: request })
        .unwrap()
        .unwrap();
    bob.exchange_member_profile(repo_id, Import { code: snapshot })
        .unwrap();

    let members = bob.list_repo_members(repo_id).unwrap();
    let current = members.iter().find(|member| member.is_self).unwrap();
    assert_eq!(current.member_tag, original.member_tag);
    assert_eq!(current.role, original.role);
    assert_eq!(
        current
            .confirmed_profile
            .as_ref()
            .unwrap()
            .requested_username,
        "deniz_2"
    );
    assert_eq!(
        current.confirmed_profile.as_ref().unwrap().display_name,
        "Deniz"
    );
    assert_ne!(
        current.member_tag,
        members
            .iter()
            .find(|member| !member.is_self)
            .unwrap()
            .member_tag
    );
    let new_messages = alice.read_channel_messages(repo_id, None).await.unwrap();
    let updated = new_messages
        .iter()
        .find(|message| message.event_hash_short == authored.event_hash_short)
        .unwrap();
    assert_eq!(updated.author_pubkey_hash, authored.author_pubkey_hash);
    assert_eq!(updated.author_hint, "Deniz");

    bob.save_member_profile_draft(repo_id, "Deniz Yeni", "deniz_yeni")
        .unwrap();
    bob.exchange_member_profile(repo_id, Request).unwrap();
    if bob.server_url().unwrap().is_some() {
        bob.fetch_repo(repo_id).await.unwrap();
    } else {
        bob.sync_p2p_repo(repo_id).await.unwrap();
    }
    alice.fetch_repo(repo_id).await.unwrap();
    bob.fetch_repo(repo_id).await.unwrap();
    assert_eq!(bob.export_invite_bundle(None).unwrap(), invite);
    let renamed = bob
        .list_repo_members(repo_id)
        .unwrap()
        .into_iter()
        .find(|member| member.is_self)
        .unwrap();
    assert_eq!(renamed.member_tag, original.member_tag);
    assert_eq!(
        renamed.confirmed_profile.unwrap().requested_username,
        "deniz_yeni"
    );
    let messages = alice.read_channel_messages(repo_id, None).await.unwrap();
    let updated = messages
        .iter()
        .find(|message| message.event_hash_short == authored.event_hash_short)
        .unwrap();
    assert_eq!(updated.author_pubkey_hash, authored.author_pubkey_hash);
    assert_eq!(updated.author_hint, "Deniz Yeni");

    let tmp = TempDir::new().unwrap();
    let archive = tmp.path().join("profiles.ngbak");
    let kit = tmp.path().join("alice.recovery");
    let restored = tmp.path().join("restored");
    let passphrase = "correct-horse-battery-staple";
    alice.export_recovery_kit(passphrase, &kit).unwrap();
    alice.export_cold_backup(repo_id, &archive).await.unwrap();
    let mut archive_bytes = std::fs::read(&archive).unwrap();
    assert!(!archive_bytes
        .windows(b"deniz_yeni".len())
        .any(|window| window == b"deniz_yeni"));
    *archive_bytes.last_mut().unwrap() ^= 1;
    let tampered = tmp.path().join("tampered.ngbak");
    std::fs::write(&tampered, archive_bytes).unwrap();
    let (fresh, _) = make_backend(tmp.path().join("fresh-identity-store"));
    let fresh = fresh.with_p2p_loopback();
    assert!(fresh
        .restore_cold_backup(&tampered, &kit, passphrase, &restored)
        .await
        .is_err());
    assert!(!restored.exists());
    fresh
        .restore_cold_backup(&archive, &kit, passphrase, &restored)
        .await
        .unwrap();
    let state = ng_core::load_repo_state(&restored).unwrap();
    let registry =
        ng_core::member_profiles::ProfileRegistry::new(fresh.data_dir(), &state.epochs).unwrap();
    assert!(registry.profiles().unwrap().is_empty());
    registry.merge_restored_snapshot(&restored).unwrap();
    let profiles = registry.profiles().unwrap();
    assert_eq!(profiles.len(), 2);
    assert!(profiles
        .values()
        .any(|profile| profile.requested_username == "deniz_yeni"));
    fresh.shutdown_p2p().await.unwrap();
}

#[test]
fn offline_project_templates_preserve_existing_files() {
    let temp = TempDir::new().unwrap();
    let project = temp.path().join("web");
    ng_desktop::templates::create_project_from_template(
        &project,
        ng_desktop::templates::StarterTemplate::WebStatic,
    )
    .unwrap();
    assert!(project.join("index.html").is_file());
    std::fs::write(project.join("index.html"), b"user work").unwrap();
    assert!(ng_desktop::templates::create_project_from_template(
        &project,
        ng_desktop::templates::StarterTemplate::WebStatic
    )
    .is_err());
    assert_eq!(
        std::fs::read(project.join("index.html")).unwrap(),
        b"user work"
    );
}

#[tokio::test]
async fn local_save_and_explicit_share_preserve_new_unsaved_edits() {
    let temp = TempDir::new().unwrap();
    let (backend, _) = make_backend(temp.path().join("state"));
    backend.init_identity_p2p().await.unwrap();
    let path = temp.path().join("repo");
    let project = backend
        .init_repo_p2p(&path, "local saves", default_full_policy())
        .await
        .unwrap();
    let file = path.join("app.txt");
    std::fs::write(&file, "saved contents\n").unwrap();
    let oid = backend
        .save_project_changes(project.repo_id, "First version", "Tester", "test@localhost")
        .await
        .unwrap();
    assert!(load_repo_state(&path).unwrap().latest_manifest.is_none());

    std::fs::write(&file, "unsaved edit\n").unwrap();
    assert!(backend
        .publish_saved_changes(project.repo_id, &"0".repeat(oid.len()), None)
        .await
        .is_err());
    assert!(load_repo_state(&path).unwrap().latest_manifest.is_none());
    let result = backend
        .publish_saved_changes(project.repo_id, &oid, None)
        .await
        .unwrap();
    assert_eq!(result.commit_oid, oid);
    assert_eq!(result.changed_files_count, 0);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "unsaved edit\n");
    assert_eq!(
        backend
            .get_ai_change_summary(project.repo_id)
            .unwrap()
            .modified,
        ["app.txt"]
    );
    backend.shutdown_p2p().await.unwrap();
}

#[tokio::test]
async fn time_machine_previews_and_restores_tracked_ai_edits() {
    let temp = TempDir::new().unwrap();
    let (backend, _) = make_backend(temp.path().join("state"));
    backend.init_identity_p2p().await.unwrap();
    let path = temp.path().join("repo");
    let repo = backend
        .init_repo_p2p(&path, "undo", default_full_policy())
        .await
        .unwrap();
    std::fs::write(path.join("app.txt"), "working\n").unwrap();
    let (commit, _) =
        create_worktree_commit(&path, "snapshot", "Tester", "test@example.test", None).unwrap();
    std::fs::write(path.join("app.txt"), "broken\n").unwrap();
    let summary = backend.get_ai_change_summary(repo.repo_id).unwrap();
    assert_eq!(summary.modified, vec!["app.txt"]);
    backend
        .restore_time_machine_commit(repo.repo_id, &commit)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(path.join("app.txt")).unwrap(),
        "working\n"
    );
    let git_repo = gix::open(&path).unwrap();
    let refs = git_repo.references().unwrap();
    assert_eq!(refs.prefixed("refs/netground/undo/").unwrap().count(), 1);
    backend.shutdown_p2p().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_project_menu_preserves_history_keys_membership_and_refuses_wrong_folder() {
    let tmp = TempDir::new().unwrap();
    let data = tmp.path().join("profile");
    let path = tmp.path().join("atlas");
    let moved = tmp.path().join("Atlas taşındı");
    let other = tmp.path().join("other");
    let (backend, vault) = make_backend(data.clone());
    let b = backend.with_p2p_loopback();
    b.init_identity_p2p().await.unwrap();
    let second = b
        .init_repo_p2p(&other, "Other", default_full_policy())
        .await
        .unwrap()
        .repo_id;
    let id = b
        .init_repo_p2p(&path, "Atlas", default_full_policy())
        .await
        .unwrap()
        .repo_id;
    std::fs::write(path.join("dirty.txt"), "pending").unwrap();
    b.send_channel_message(id, "genel", "history")
        .await
        .unwrap();
    let before = load_repo_state(&path).unwrap();
    let key = vault.load_device_identity().unwrap().unwrap().device_id;
    b.set_project_favorite(id, true).await.unwrap();
    assert_eq!(b.get_overview().await.unwrap().workspaces[0].repo_id, id);
    assert!(b.reconnect_project(id, &other).await.is_err());
    std::fs::rename(&path, &moved).unwrap();
    std::fs::rename(&other, &path).unwrap();
    let overview = b.get_overview().await.unwrap();
    assert!(overview.workspaces.is_empty());
    assert!(overview.project_links.iter().all(|l| !l.connected));
    assert!(b.get_repo_status(id).is_err());
    assert!(b.reconnect_project(id, &path).await.is_err());
    std::fs::rename(&path, &other).unwrap();
    b.reconnect_project(id, &moved).await.unwrap();
    assert_eq!(
        b.project_folder(id).unwrap().canonicalize().unwrap(),
        moved.canonicalize().unwrap()
    );
    b.set_project_hidden(id, true).await.unwrap();
    assert_eq!(
        b.get_overview().await.unwrap().workspaces[0].repo_id,
        second
    );
    b.shutdown_p2p().await.unwrap();
    drop(b);
    let b = DesktopBackend::new(data, vault.clone(), Arc::new(AllowAllGate)).with_p2p_loopback();
    let overview = b.get_overview().await.unwrap();
    assert_eq!(overview.workspaces.len(), 1);
    assert!(overview
        .project_links
        .iter()
        .any(|l| l.repo_id == id && l.hidden && l.favorite));
    b.set_project_hidden(id, false).await.unwrap();
    assert_eq!(b.get_overview().await.unwrap().workspaces[0].repo_id, id);
    b.set_project_favorite(id, false).await.unwrap();
    assert_eq!(
        b.get_overview().await.unwrap().workspaces[0].repo_id,
        second
    );
    assert_eq!(load_repo_state(&moved).unwrap(), before);
    assert_eq!(std::fs::read(moved.join("dirty.txt")).unwrap(), b"pending");
    assert_eq!(
        vault.load_device_identity().unwrap().unwrap().device_id,
        key
    );
    assert_eq!(
        b.read_channel_messages(id, Some("genel")).await.unwrap()[0].message,
        "history"
    );
    b.shutdown_p2p().await.unwrap();
}

#[tokio::test]
async fn hosted_project_menu_checks_device_and_mode_before_reconnecting() {
    let server = TestServer::start().await;
    let temp = TempDir::new().unwrap();
    let dir = temp.path().join("owner");
    let (owner, _) = make_backend(dir.clone());
    let (other, wrong_vault) = make_backend(temp.path().join("other"));
    owner.init_identity(&server.url, None).await.unwrap();
    other.init_identity(&server.url, None).await.unwrap();
    let path = temp.path().join("checkout");
    std::fs::create_dir_all(&path).unwrap();
    let id = owner
        .init_repo(&path, "HostedMenu", default_full_policy())
        .await
        .unwrap()
        .repo_id;
    owner.set_project_hidden(id, true).await.unwrap();
    assert!(owner.search_palette("HostedMenu").await.unwrap().is_empty());
    owner.set_project_hidden(id, false).await.unwrap();
    assert!(!owner.search_palette("HostedMenu").await.unwrap().is_empty());
    let moved = temp.path().join("moved");
    std::fs::rename(path, &moved).unwrap();
    let original = load_repo_state(&moved).unwrap();
    let wrong = DesktopBackend::new(dir.clone(), wrong_vault, Arc::new(AllowAllGate));
    let registry = std::fs::read(dir.join("repos.json")).unwrap();
    assert!(wrong.reconnect_project(id, &moved).await.is_err());
    let mut changed = original.clone();
    changed.sync_mode = ng_core::RepoSyncMode::P2p;
    save_repo_state(&moved, &changed).unwrap();
    assert!(owner.reconnect_project(id, &moved).await.is_err());
    assert_eq!(std::fs::read(dir.join("repos.json")).unwrap(), registry);
    save_repo_state(&moved, &original).unwrap();
    owner.reconnect_project(id, &moved).await.unwrap();
    assert_eq!(owner.project_folder(id).unwrap(), moved);
    assert_eq!(load_repo_state(&moved).unwrap(), original);
}

async fn check_reply(b: &DesktopBackend, id: uuid::Uuid) {
    b.send_channel_message(id, "genel", "source").await.unwrap();
    let source = b
        .read_channel_messages(id, Some("genel"))
        .await
        .unwrap()
        .pop()
        .unwrap();
    let target = &source.message_id;
    assert!(b
        .reply_to_message(id, "duyurular", "wrong channel", target)
        .await
        .is_err());
    assert!(b
        .reply_to_message(id, "genel", "missing", &"0".repeat(64))
        .await
        .is_err());
    b.reply_to_message(id, "genel", "answer", target)
        .await
        .unwrap();
    let read = || b.read_channel_messages(id, Some("genel"));
    let messages = read().await.unwrap();
    assert!(
        Box::pin(b.set_message_mark(id, "duyurular", target, "pin", true))
            .await
            .is_err()
    );
    assert!(
        Box::pin(b.set_message_mark(id, "genel", target, "role", true))
            .await
            .is_err()
    );
    Box::pin(b.set_message_mark(id, "genel", target, "pin", true))
        .await
        .unwrap();
    Box::pin(b.set_message_mark(id, "genel", target, "👍", true))
        .await
        .unwrap();
    let marked = read().await.unwrap();
    assert_eq!(marked.len(), 2);
    let selected = marked.iter().find(|m| m.message_id == *target).unwrap();
    assert!(selected.marks.pinned);
    assert_eq!(selected.marks.reactions["👍"], 1);
    assert!(selected.marks.mine.contains("👍"));
    let reply = messages.iter().find(|m| m.message == "answer").unwrap();
    assert_eq!(reply.reply_to.as_ref(), Some(target));
    b.set_chat_message_hidden(id, target, true).await.unwrap();
    assert!(b
        .reply_to_message(id, "genel", "hidden", target)
        .await
        .is_err());
    let hidden = read().await.unwrap();
    assert!(hidden
        .iter()
        .all(|m| !m.marks.pinned && m.marks.reactions.is_empty()));
    assert!(
        Box::pin(b.set_message_mark(id, "genel", target, "❤️", true))
            .await
            .is_err()
    );
    assert!(hidden
        .iter()
        .all(|m| m.reply_to.is_none() && !m.message.contains("source")));
    b.set_chat_message_hidden(id, target, false).await.unwrap();
    assert!(read()
        .await
        .unwrap()
        .iter()
        .any(|m| m.reply_to.as_ref() == Some(target)));
    Box::pin(b.set_message_mark(id, "genel", target, "👍", false))
        .await
        .unwrap();
    assert!(read()
        .await
        .unwrap()
        .iter()
        .all(|m| m.marks.reactions.is_empty()));
    b.revise_message(id, "genel", target, 0, Some("revision"))
        .await
        .unwrap();
    assert!(b
        .revise_message(id, "genel", target, 0, Some("stale"))
        .await
        .is_err());
    let edited = read().await.unwrap();
    assert_eq!(edited.len(), 2);
    assert!(edited
        .iter()
        .any(|m| m.message_id == *target && m.message == "revision" && m.generation == 1));
    b.set_chat_message_hidden(id, target, true).await.unwrap();
    assert!(b
        .revise_message(id, "genel", target, 1, Some("bypass"))
        .await
        .is_err());
    b.set_chat_message_hidden(id, target, false).await.unwrap();
    b.revise_message(id, "genel", target, 1, None)
        .await
        .unwrap();
    assert!(b
        .revise_message(id, "genel", target, 2, Some("resurrect"))
        .await
        .is_err());
    let final_view = read().await.unwrap();
    assert_eq!(final_view.len(), 2);
    assert!(final_view
        .iter()
        .any(|m| m.retracted && m.message.is_empty()));
    assert!(final_view
        .iter()
        .all(|m| m.reply_to.is_none() && !m.marks.pinned));
    assert!(
        Box::pin(b.set_message_mark(id, "genel", target, "pin", true))
            .await
            .is_err()
    );
    assert_eq!(
        b.list_channels(id)
            .await
            .unwrap()
            .iter()
            .find(|c| c.id == "genel")
            .unwrap()
            .message_count,
        2
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_channel_replies_use_only_visible_sources() {
    let tmp = TempDir::new().unwrap();
    let b = make_backend(tmp.path().join("peer")).0.with_p2p_loopback();
    b.init_identity_p2p().await.unwrap();
    let id = b
        .init_repo_p2p(&tmp.path().join("peer-repo"), "Peer", default_full_policy())
        .await
        .unwrap()
        .repo_id;
    check_reply(&b, id).await;
    b.shutdown_p2p().await.unwrap();

    let server = TestServer::start().await;
    let b = make_backend(tmp.path().join("hosted")).0;
    b.init_identity(&server.url, None).await.unwrap();
    let path = tmp.path().join("server-repo");
    std::fs::create_dir_all(&path).unwrap();
    let id = b
        .init_repo(&path, "Hosted", default_full_policy())
        .await
        .unwrap()
        .repo_id;
    check_reply(&b, id).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_project_rename_p2p() {
    verify_project_rename(None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_project_rename_hosted() {
    let server = TestServer::start().await;
    verify_project_rename(Some(&server.url)).await;
}

async fn verify_project_rename(url: Option<&str>) {
    let t = TempDir::new().unwrap();
    let (owner, _) = make_backend(t.path().join("owner-state"));
    let (peer, _) = make_backend(t.path().join("peer-state"));
    let owner = owner.with_p2p_loopback();
    let peer = peer.with_p2p_loopback();
    let a = t.path().join("a");
    let b = t.path().join("b");
    std::fs::create_dir_all(&a).unwrap();
    let mut policy = default_full_policy();
    policy.social_history = SocialHistoryPolicy::FromJoin;
    let id = if let Some(url) = url {
        owner.init_identity(url, None).await.unwrap();
        peer.init_identity(url, None).await.unwrap();
        let id = owner.init_repo(&a, "Atlas", policy).await.unwrap().repo_id;
        std::fs::write(a.join("seed.txt"), "seed").unwrap();
        owner
            .commit_and_push(id, "seed", "Owner", "a@example.invalid", None, None)
            .await
            .unwrap();
        id
    } else {
        owner.init_identity_p2p().await.unwrap();
        peer.init_identity_p2p().await.unwrap();
        owner
            .init_repo_p2p(&a, "Atlas", policy)
            .await
            .unwrap()
            .repo_id
    };
    let dirty = a.join("working.txt");
    std::fs::write(&dirty, "uncommitted").unwrap();
    for bad in ["", "bad\nname", "bad\u{202e}txt", &id.to_string()] {
        assert!(owner.rename_project(id, "Atlas", bad).await.is_err());
    }
    owner
        .rename_project(id, "Atlas", "Tasarım 日本")
        .await
        .unwrap();
    let bundle = peer.export_invite_bundle(None).unwrap();
    owner
        .invite_member(id, &bundle, Role::Member)
        .await
        .unwrap();
    if url.is_some() {
        peer.clone_repo(id, &b).await.unwrap();
    } else {
        let ticket = owner.get_repo_p2p_ticket(id, None).await.unwrap();
        peer.clone_repo_p2p(&ticket, &b).await.unwrap();
    }
    peer.fetch_repo(id).await.unwrap();
    assert_eq!(
        peer.get_overview().await.unwrap().workspaces[0].repo_name,
        "Tasarım 日本"
    );
    let target = peer
        .list_repo_members(id)
        .unwrap()
        .into_iter()
        .find(|m| m.is_self)
        .unwrap()
        .user_pubkey_hash;
    assert!(peer.rename_project(id, "Tasarım 日本", "No").await.is_err());
    for role in [Role::Moderator, Role::ReadOnly] {
        owner.set_member_role(id, &target, role).await.unwrap();
        peer.fetch_repo(id).await.unwrap();
        assert!(peer.rename_project(id, "Tasarım 日本", "No").await.is_err());
    }
    assert!(peer
        .read_channel_messages(id, None)
        .await
        .unwrap()
        .iter()
        .all(|m| !m.message.contains("[project]")));
    assert!(owner.rename_project(id, "Atlas", "Stale").await.is_err());
    let before = load_repo_state(&a).unwrap();
    owner
        .rename_project(id, "Tasarım 日本", "Yeni Atlas")
        .await
        .unwrap();
    peer.fetch_repo(id).await.unwrap();
    let overview = peer.get_overview().await.unwrap();
    assert_eq!(overview.workspaces[0].repo_name, "Yeni Atlas");
    assert_eq!(overview.project_links[0].repo_name, "Yeni Atlas");
    assert_eq!(std::fs::read_to_string(dirty).unwrap(), "uncommitted");
    assert_eq!(load_repo_state(&a).unwrap().epochs, before.epochs);
    assert_eq!(load_repo_state(&b).unwrap().repo_id, id);

    let version = before.current_epoch().unwrap().epoch;
    let actor = owner
        .list_repo_members(id)
        .unwrap()
        .into_iter()
        .find(|m| m.is_self)
        .unwrap()
        .user_pubkey_hash;
    assert!(owner.leave_request(id, version).is_err());
    let stale = peer.leave_request(id, version).unwrap();
    assert!(owner.transfer_admin(id, &actor, version).await.is_err());
    assert!(owner
        .transfer_admin(id, &target, version - 1)
        .await
        .is_err());
    assert!(peer.transfer_admin(id, &actor, version).await.is_err());
    assert_eq!(
        owner.transfer_admin(id, &target, version).await.unwrap(),
        version + 1
    );
    assert!(owner.transfer_admin(id, &target, version).await.is_err());
    peer.fetch_repo(id).await.unwrap();
    for client in [&owner, &peer] {
        let members = client.list_repo_members(id).unwrap();
        assert_eq!(
            members
                .iter()
                .find(|m| m.user_pubkey_hash == actor)
                .unwrap()
                .role,
            "Member"
        );
        assert_eq!(
            members
                .iter()
                .find(|m| m.user_pubkey_hash == target)
                .unwrap()
                .role,
            "Admin"
        );
    }
    assert!(owner.rename_project(id, "Yeni Atlas", "No").await.is_err());
    peer.rename_project(id, "Yeni Atlas", "Devir")
        .await
        .unwrap();
    assert!(peer.leave_request(id, version + 1).is_err());
    assert!(owner.leave_request(id, version).is_err());
    let request = owner.leave_request(id, version + 1).unwrap();
    assert!(peer.accept_leave(id, &actor, &stale).await.is_err());
    assert!(peer.accept_leave(id, &target, &request).await.is_err());
    assert!(peer
        .accept_leave(id, &actor, &format!("{request}A"))
        .await
        .is_err());
    assert!(owner.accept_leave(id, &actor, &request).await.is_err());
    assert_eq!(
        peer.accept_leave(id, &actor, &request).await.unwrap(),
        version + 2
    );
    assert!(peer.accept_leave(id, &actor, &request).await.is_err());
    assert_eq!(peer.list_repo_members(id).unwrap().len(), 1);
    assert_eq!(
        load_repo_state(&b).unwrap().current_epoch().unwrap().epoch,
        version + 2
    );
    assert_eq!(
        std::fs::read_to_string(a.join("working.txt")).unwrap(),
        "uncommitted"
    );
    if url.is_none() {
        peer.shutdown_p2p().await.unwrap();
        owner.shutdown_p2p().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn project_handoff_recovery_p2p() {
    let temp = TempDir::new().unwrap();
    let root = temp.path();
    let (owner, _) = make_backend(root.join("owner"));
    let (peer, vault) = make_backend(root.join("peer"));
    let owner = owner.with_p2p_loopback();
    let peer = peer.with_p2p_loopback();
    owner.init_identity_p2p().await.unwrap();
    peer.init_identity_p2p().await.unwrap();
    let a = root.join("a");
    let b = root.join("b");
    let mut policy = default_full_policy();
    policy.social_history = SocialHistoryPolicy::FromJoin;
    let id = owner
        .init_repo_p2p(&a, "Original", policy)
        .await
        .unwrap()
        .repo_id;
    std::fs::write(a.join("seed.txt"), "recover me").unwrap();
    owner
        .commit_and_push(id, "seed", "Owner", "a@example.invalid", None, None)
        .await
        .unwrap();
    let bundle = peer.export_invite_bundle(None).unwrap();
    let version = owner
        .invite_member(id, &bundle, Role::Member)
        .await
        .unwrap();
    let ticket = owner.get_repo_p2p_ticket(id, None).await.unwrap();
    peer.clone_repo_p2p(&ticket, &b).await.unwrap();
    let members = owner.list_repo_members(id).unwrap();
    let actor = &members.iter().find(|m| m.is_self).unwrap().user_pubkey_hash;
    let target = &members
        .iter()
        .find(|m| !m.is_self)
        .unwrap()
        .user_pubkey_hash;
    owner
        .rename_project(id, "Original", "Recovered Atlas")
        .await
        .unwrap();
    owner.transfer_admin(id, target, version).await.unwrap();
    peer.fetch_repo(id).await.unwrap();
    let code = owner.leave_request(id, version + 1).unwrap();
    peer.accept_leave(id, actor, &code).await.unwrap();
    peer.send_channel_message(id, "genel", "after leave")
        .await
        .unwrap();
    let _ = owner.fetch_repo(id).await;
    assert!(owner
        .read_channel_messages(id, Some("genel"))
        .await
        .unwrap_or_default()
        .iter()
        .all(|m| m.message != "after leave"));
    let kit = root.join("peer.recovery");
    let archive = root.join("project.ngbak");
    let pass = "test-handoff-recovery-only";
    peer.export_recovery_kit(pass, &kit).unwrap();
    peer.export_cold_backup(id, &archive).await.unwrap();
    peer.shutdown_p2p().await.unwrap();
    owner.shutdown_p2p().await.unwrap();
    let recovered =
        DesktopBackend::new(root.join("new"), vault, Arc::new(AllowAllGate)).with_p2p_loopback();
    let dest = root.join("restored");
    recovered
        .restore_cold_backup(&archive, &kit, pass, &dest)
        .await
        .unwrap();
    let current = recovered.list_repo_members(id).unwrap();
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].user_pubkey_hash, *target);
    assert_eq!(current[0].role, "Admin");
    assert!(recovered.leave_request(id, version + 2).is_err());
    assert_eq!(
        recovered.get_overview().await.unwrap().workspaces[0].repo_name,
        "Recovered Atlas"
    );
    assert_eq!(
        std::fs::read_to_string(dest.join("seed.txt")).unwrap(),
        "recover me"
    );
    assert!(recovered
        .read_channel_messages(id, Some("genel"))
        .await
        .unwrap()
        .iter()
        .any(|m| m.message == "after leave"));
    recovered.shutdown_p2p().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_work_cards_and_review_roles() {
    use ng_desktop::backend::{WorkChange, WorkDraft, WorkStatus};
    let t = TempDir::new().unwrap();
    let (owner, _) = make_backend(t.path().join("owner"));
    let (peer, _) = make_backend(t.path().join("peer"));
    let owner = owner.with_p2p_loopback();
    let peer = peer.with_p2p_loopback();
    owner.init_identity_p2p().await.unwrap();
    peer.init_identity_p2p().await.unwrap();
    let a = t.path().join("a");
    let mut policy = default_full_policy();
    policy.social_history = SocialHistoryPolicy::FromJoin;
    let id = owner
        .init_repo_p2p(&a, "Work", policy)
        .await
        .unwrap()
        .repo_id;
    Box::pin(owner.change_work(
        id,
        WorkChange::Create(WorkDraft {
            title: "old".into(),
            description: "prejoin".into(),
            member: None,
            label: None,
            commit: None,
        }),
    ))
    .await
    .unwrap();
    let old = owner.list_work(id).await.unwrap().remove(0);
    owner
        .invite_member(id, &peer.export_invite_bundle(None).unwrap(), Role::Member)
        .await
        .unwrap();
    peer.clone_repo_p2p(
        &owner.get_repo_p2p_ticket(id, None).await.unwrap(),
        &t.path().join("b"),
    )
    .await
    .unwrap();
    let user = peer
        .list_repo_members(id)
        .unwrap()
        .into_iter()
        .find(|m| m.is_self)
        .unwrap()
        .user_pubkey_hash;
    std::fs::write(a.join("one.txt"), "one").unwrap();
    let head = owner
        .save_project_changes(id, "seed", "Owner", "a@example.invalid")
        .await
        .unwrap();
    Box::pin(owner.send_review_comment(
        id,
        head.clone(),
        "one.txt".into(),
        1,
        1,
        "check".into(),
        ReviewStatus::CommentOnly,
    ))
    .await
    .unwrap();
    Box::pin(owner.change_work(
        id,
        WorkChange::Move {
            id: old.id,
            revision: old.revision,
            status: WorkStatus::Done,
        },
    ))
    .await
    .unwrap();
    let label = uuid::Uuid::new_v4();
    Box::pin(owner.update_task_labels(
        id,
        ng_social::TaskLabelChange::Create {
            id: label,
            name: "Design".into(),
        },
    ))
    .await
    .unwrap();
    let draft = WorkDraft {
        title: "Polish".into(),
        description: "Check contrast".into(),
        member: None,
        label: Some(label),
        commit: Some(head.clone()),
    };
    let create = |d| WorkChange::Create(d);
    let mut bad = draft.clone();
    bad.member = Some(user.clone());
    assert!(Box::pin(owner.change_work(id, create(bad))).await.is_err());
    Box::pin(owner.change_work(id, create(draft.clone())))
        .await
        .unwrap();
    peer.fetch_repo(id).await.unwrap();
    let messages = peer.read_channel_messages(id, None).await.unwrap();
    assert!(!messages.iter().any(|m| m.message.contains("[work]")));
    let review = &messages
        .iter()
        .find(|m| m.kind == "review_comment")
        .unwrap()
        .message_id;
    assert!(
        Box::pin(peer.set_message_mark(id, "genel", review, "resolved", true))
            .await
            .is_err()
    );
    let list = peer.list_work(id).await.unwrap();
    assert_eq!(list.len(), 1);
    let card = &list[0];
    assert_eq!(card.draft, draft);
    let change = || WorkChange::Move {
        id: card.id.clone(),
        revision: card.revision.clone(),
        status: WorkStatus::Doing,
    };
    Box::pin(peer.change_work(id, change())).await.unwrap();
    assert!(Box::pin(peer.change_work(id, change())).await.is_err());
    peer.sync_p2p_repo(id).await.unwrap();
    owner.fetch_repo(id).await.unwrap();
    let owner_doing = owner
        .list_work(id)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.id == card.id)
        .unwrap();
    assert_eq!(owner_doing.status, WorkStatus::Doing);
    // Concurrent moves from the same synced revision converge deterministically on both peers.
    Box::pin(owner.change_work(
        id,
        WorkChange::Move {
            id: card.id.clone(),
            revision: owner_doing.revision.clone(),
            status: WorkStatus::Done,
        },
    ))
    .await
    .unwrap();
    Box::pin(peer.change_work(
        id,
        WorkChange::Move {
            id: card.id.clone(),
            revision: owner_doing.revision.clone(),
            status: WorkStatus::Todo,
        },
    ))
    .await
    .unwrap();
    let owner_local_rev = owner
        .list_work(id)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.id == card.id)
        .unwrap()
        .revision;
    let peer_local_rev = peer
        .list_work(id)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.id == card.id)
        .unwrap()
        .revision;
    peer.sync_p2p_repo(id).await.unwrap();
    owner.fetch_repo(id).await.unwrap();
    peer.fetch_repo(id).await.unwrap();
    let owner_conv = owner
        .list_work(id)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.id == card.id)
        .unwrap();
    let peer_conv = peer
        .list_work(id)
        .await
        .unwrap()
        .into_iter()
        .find(|c| c.id == card.id)
        .unwrap();
    assert_eq!(owner_conv.revision, peer_conv.revision);
    assert_eq!(owner_conv.status, peer_conv.status);
    let losing_rev = if owner_conv.revision == owner_local_rev {
        peer_local_rev
    } else {
        owner_local_rev
    };
    let next_status = if owner_conv.status == WorkStatus::Done {
        WorkStatus::Todo
    } else {
        WorkStatus::Done
    };
    assert!(Box::pin(owner.change_work(
        id,
        WorkChange::Move {
            id: card.id.clone(),
            revision: losing_rev,
            status: next_status,
        },
    ))
    .await
    .is_err());
    Box::pin(owner.change_work(
        id,
        WorkChange::Move {
            id: card.id.clone(),
            revision: owner_conv.revision.clone(),
            status: next_status,
        },
    ))
    .await
    .unwrap();
    peer.fetch_repo(id).await.unwrap();
    assert_eq!(
        peer.list_work(id)
            .await
            .unwrap()
            .into_iter()
            .find(|c| c.id == card.id)
            .unwrap()
            .status,
        next_status
    );
    Box::pin(owner.set_member_role(id, &user, Role::Moderator))
        .await
        .unwrap();
    peer.fetch_repo(id).await.unwrap();
    Box::pin(peer.set_message_mark(id, "genel", review, "resolved", true))
        .await
        .unwrap();
    peer.sync_p2p_repo(id).await.unwrap();
    owner.fetch_repo(id).await.unwrap();
    assert!(owner
        .read_channel_messages(id, None)
        .await
        .unwrap()
        .iter()
        .any(|m| m.message_id == *review && m.marks.resolved));
    Box::pin(owner.set_member_role(id, &user, Role::ReadOnly))
        .await
        .unwrap();
    peer.fetch_repo(id).await.unwrap();
    assert!(
        Box::pin(peer.set_message_mark(id, "genel", review, "resolved", false))
            .await
            .is_err()
    );
    let mut personal = draft.clone();
    personal.member = Some(user.clone());
    personal.label = None;
    Box::pin(owner.change_work(id, create(personal)))
        .await
        .unwrap();
    peer.fetch_repo(id).await.unwrap();
    assert_eq!(peer.list_work(id).await.unwrap().len(), 2);
    assert!(Box::pin(peer.change_work(id, create(draft))).await.is_err());
    assert!(peer
        .switch_branch(id, "main", &head, "denied", None)
        .await
        .is_err());
    owner.shutdown_p2p().await.unwrap();
    peer.shutdown_p2p().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_invite_grants_expiry_revocation_and_audit() {
    use ng_core::invites::{InviteAuditAction, InviteStatus};

    for hosted in [false, true] {
        let t = TempDir::new().unwrap();
        let (owner, owner_vault) = make_backend(t.path().join("owner"));
        let (bob, _) = make_backend(t.path().join("bob"));
        let (carol, _) = make_backend(t.path().join("carol"));
        let (owner, bob, carol) = if hosted {
            (owner, bob, carol)
        } else {
            (
                owner.with_p2p_loopback(),
                bob.with_p2p_loopback(),
                carol.with_p2p_loopback(),
            )
        };
        let mut _server = None;
        let repo_id = if hosted {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let router = ng_server::build_router(ng_server::ServerConfig {
                bind_addr: addr,
                db_url: format!("sqlite://{}", t.path().join("db.sqlite").display()),
                blob_dir: t.path().join("blobs"),
                registration_invite_code: None,
            })
            .await
            .unwrap();
            _server = Some(tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap()
            }));
            let url = format!("http://{addr}");
            owner.init_identity(&url, None).await.unwrap();
            bob.init_identity(&url, None).await.unwrap();
            carol.init_identity(&url, None).await.unwrap();
            let mut policy = default_full_policy();
            policy.social_history = SocialHistoryPolicy::FromJoin;
            owner
                .init_repo(&t.path().join("a"), "Invites", policy)
                .await
                .unwrap()
                .repo_id
        } else {
            owner.init_identity_p2p().await.unwrap();
            bob.init_identity_p2p().await.unwrap();
            carol.init_identity_p2p().await.unwrap();
            let mut policy = default_full_policy();
            policy.social_history = SocialHistoryPolicy::FromJoin;
            owner
                .init_repo_p2p(&t.path().join("a"), "Invites", policy)
                .await
                .unwrap()
                .repo_id
        };

        let bob_bundle = bob.export_invite_bundle(None).unwrap();
        let carol_bundle = carol.export_invite_bundle(None).unwrap();

        // Bounds check: 0 hours and 0 uses rejected.
        assert!(owner
            .create_invite_grant(repo_id, Role::Member, 0, 1, None, None)
            .await
            .is_err());
        assert!(owner
            .create_invite_grant(repo_id, Role::Member, 24, 0, None, None)
            .await
            .is_err());

        // Audience-bound grant for Bob.
        let bob_grant = owner
            .create_invite_grant(
                repo_id,
                Role::Member,
                24,
                1,
                Some(&bob_bundle),
                Some("Bob QA"),
            )
            .await
            .unwrap();
        assert_eq!(bob_grant.status, InviteStatus::Active);
        assert!(bob_grant.grant_code.starts_with("nginv1:"));
        assert!(bob_grant.audience_pubkey_hash.is_some());

        // Wrong audience rejected cleanly.
        assert!(owner
            .admit_member_with_invite(repo_id, bob_grant.invite_id, &carol_bundle)
            .await
            .is_err());

        // Valid admission for Bob via the bound grant.
        owner
            .admit_member_with_invite(repo_id, bob_grant.invite_id, &bob_bundle)
            .await
            .unwrap();
        // Replay rejected.
        assert!(owner
            .admit_member_with_invite(repo_id, bob_grant.invite_id, &bob_bundle)
            .await
            .is_err());

        // Second open grant revoked before use.
        let open_grant = owner
            .create_invite_grant(repo_id, Role::ReadOnly, 24, 2, None, Some("Open QA"))
            .await
            .unwrap();
        owner
            .revoke_invite_grant(repo_id, open_grant.invite_id, "leaked")
            .await
            .unwrap();
        // Double revoke rejected.
        assert!(owner
            .revoke_invite_grant(repo_id, open_grant.invite_id, "manual")
            .await
            .is_err());
        // Revoked grant cannot admit Carol.
        assert!(owner
            .admit_member_with_invite(repo_id, open_grant.invite_id, &carol_bundle)
            .await
            .is_err());

        // Previously admitted Bob stays active after revoking the unused invite.
        let members = owner.list_repo_members(repo_id).unwrap();
        assert_eq!(members.len(), 2);

        let overview = owner.list_invite_grants(repo_id).await.unwrap();
        assert!(overview.is_admin);
        assert_eq!(overview.grants.len(), 2);
        assert_eq!(
            overview
                .grants
                .iter()
                .find(|g| g.invite_id == bob_grant.invite_id)
                .unwrap()
                .status,
            InviteStatus::Exhausted
        );
        assert_eq!(
            overview
                .grants
                .iter()
                .find(|g| g.invite_id == open_grant.invite_id)
                .unwrap()
                .status,
            InviteStatus::Revoked
        );
        assert!(overview
            .audit
            .iter()
            .any(|e| e.action == InviteAuditAction::Issued));
        assert!(
            overview
                .audit
                .iter()
                .any(|e| e.action == InviteAuditAction::Accepted
                    && e.invite_id == bob_grant.invite_id)
        );
        assert!(
            overview
                .audit
                .iter()
                .any(|e| e.action == InviteAuditAction::Revoked
                    && e.invite_id == open_grant.invite_id)
        );

        // Non-admin Bob cannot issue or revoke grants.
        if hosted {
            bob.clone_repo(repo_id, &t.path().join("b")).await.unwrap();
        } else {
            let ticket = owner.get_repo_p2p_ticket(repo_id, None).await.unwrap();
            bob.clone_repo_p2p(&ticket, &t.path().join("b"))
                .await
                .unwrap();
        }
        assert!(bob
            .create_invite_grant(repo_id, Role::Member, 24, 1, None, None)
            .await
            .is_err());
        assert!(bob
            .revoke_invite_grant(repo_id, bob_grant.invite_id, "manual")
            .await
            .is_err());

        // Invite lifecycle events never leak into chat message list.
        let msgs = owner
            .read_channel_messages(repo_id, Some("genel"))
            .await
            .unwrap();
        assert!(msgs.is_empty());

        // P2P cold backup v2 preserves invite ledger & audit offline.
        if !hosted {
            let archive = t.path().join("invites.ngbak");
            let kit = t.path().join("owner.ngkit");
            let pass = "correct horse battery staple";
            owner.export_recovery_kit(pass, &kit).unwrap();
            owner.export_cold_backup(repo_id, &archive).await.unwrap();
            let restored = DesktopBackend::new(
                t.path().join("restored"),
                owner_vault.clone(),
                Arc::new(AllowAllGate),
            )
            .with_p2p_loopback();
            restored
                .restore_cold_backup(&archive, &kit, pass, &t.path().join("r"))
                .await
                .unwrap();
            let ov = restored.list_invite_grants(repo_id).await.unwrap();
            assert_eq!(ov.grants.len(), 2);
            assert!(ov
                .grants
                .iter()
                .any(|g| g.invite_id == open_grant.invite_id && g.status == InviteStatus::Revoked));
            restored.shutdown_p2p().await.unwrap();
            owner.shutdown_p2p().await.unwrap();
            bob.shutdown_p2p().await.unwrap();
            carol.shutdown_p2p().await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_channels_cryptographic_isolation_rotation_and_offline_restore() {
    use ng_core::private_channels::PrivateChannelLedger;
    use ng_crypto::RecoveryKit;

    for hosted in [false, true] {
        let t = TempDir::new().unwrap();
        let (owner, owner_vault) = make_backend(t.path().join("owner"));
        let (bob, _) = make_backend(t.path().join("bob"));
        let (carol, _) = make_backend(t.path().join("carol"));
        let (owner, bob, carol) = if hosted {
            (owner, bob, carol)
        } else {
            (
                owner.with_p2p_loopback(),
                bob.with_p2p_loopback(),
                carol.with_p2p_loopback(),
            )
        };
        let mut _server = None;
        let server_db_path = t.path().join("db.sqlite");
        let repo_id = if hosted {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let router = ng_server::build_router(ng_server::ServerConfig {
                bind_addr: addr,
                db_url: format!("sqlite://{}", server_db_path.display()),
                blob_dir: t.path().join("blobs"),
                registration_invite_code: None,
            })
            .await
            .unwrap();
            _server = Some(tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap()
            }));
            let url = format!("http://{addr}");
            owner.init_identity(&url, None).await.unwrap();
            bob.init_identity(&url, None).await.unwrap();
            carol.init_identity(&url, None).await.unwrap();
            let mut policy = default_full_policy();
            policy.social_history = SocialHistoryPolicy::Full;
            owner
                .init_repo(&t.path().join("a"), "PrivChat", policy)
                .await
                .unwrap()
                .repo_id
        } else {
            owner.init_identity_p2p().await.unwrap();
            bob.init_identity_p2p().await.unwrap();
            carol.init_identity_p2p().await.unwrap();
            let mut policy = default_full_policy();
            policy.social_history = SocialHistoryPolicy::Full;
            owner
                .init_repo_p2p(&t.path().join("a"), "PrivChat", policy)
                .await
                .unwrap()
                .repo_id
        };

        let owner_hash = owner
            .get_overview()
            .await
            .unwrap()
            .identity
            .unwrap()
            .pubkey_hash;
        let bob_bundle = bob.export_invite_bundle(None).unwrap();
        let bob_hash = bob
            .get_overview()
            .await
            .unwrap()
            .identity
            .unwrap()
            .pubkey_hash;
        let carol_bundle = carol.export_invite_bundle(None).unwrap();
        let carol_hash = carol
            .get_overview()
            .await
            .unwrap()
            .identity
            .unwrap()
            .pubkey_hash;

        owner
            .invite_member(repo_id, &bob_bundle, Role::Member)
            .await
            .unwrap();
        owner
            .invite_member(repo_id, &carol_bundle, Role::Member)
            .await
            .unwrap();

        if hosted {
            bob.clone_repo(repo_id, &t.path().join("b")).await.unwrap();
            carol
                .clone_repo(repo_id, &t.path().join("c"))
                .await
                .unwrap();
        } else {
            let ticket = owner.get_repo_p2p_ticket(repo_id, None).await.unwrap();
            bob.clone_repo_p2p(&ticket, &t.path().join("b"))
                .await
                .unwrap();
            carol
                .clone_repo_p2p(&ticket, &t.path().join("c"))
                .await
                .unwrap();
        }

        // Non-admin cannot create a private channel.
        assert!(bob
            .create_private_channel(
                repo_id,
                "Yetkisiz",
                "Denied",
                std::slice::from_ref(&bob_hash),
                Some("from_join"),
            )
            .await
            .is_err());

        // Alice creates FromJoin private channel for {Alice, Bob} (Carol excluded).
        let created = owner
            .create_private_channel(
                repo_id,
                "Gizli Tasarım",
                "Sadece çekirdek ekip",
                &[owner_hash.clone(), bob_hash.clone()],
                Some("from_join"),
            )
            .await
            .unwrap();
        let priv_id = created.id.clone();
        assert_eq!(created.channel_epoch, 0);
        assert!(priv_id.starts_with("priv-"));
        owner
            .send_channel_message(repo_id, &priv_id, "gizli-epoch0")
            .await
            .unwrap();

        // Sync Bob & Carol.
        if !hosted {
            bob.sync_p2p_repo(repo_id).await.unwrap();
            carol.sync_p2p_repo(repo_id).await.unwrap();
        } else {
            bob.fetch_repo(repo_id).await.unwrap();
            carol.fetch_repo(repo_id).await.unwrap();
        }

        // Blind server / P2P store must contain ZERO plaintext of title, topic, or message.
        let needle_bytes = [
            "Gizli Tasarım".as_bytes(),
            "Sadece çekirdek ekip".as_bytes(),
            "gizli-epoch0".as_bytes(),
        ];
        if hosted {
            let db_bytes = std::fs::read(&server_db_path).unwrap();
            for needle in needle_bytes {
                assert!(
                    !db_bytes.windows(needle.len()).any(|w| w == needle),
                    "plaintext leaked into server sqlite"
                );
            }
        } else {
            let p2p_db = t.path().join("owner").join("p2p").join("node.sqlite");
            if p2p_db.exists() {
                let db_bytes = std::fs::read(&p2p_db).unwrap();
                for needle in needle_bytes {
                    assert!(
                        !db_bytes.windows(needle.len()).any(|w| w == needle),
                        "plaintext leaked into p2p sqlite"
                    );
                }
            }
        }

        // Bob reads title, topic, and epoch 0 message.
        let bob_privs = bob.list_private_channels(repo_id).await.unwrap();
        assert_eq!(bob_privs.len(), 1);
        assert_eq!(bob_privs[0].title, "Gizli Tasarım");
        assert_eq!(bob_privs[0].topic, "Sadece çekirdek ekip");
        assert!(bob_privs[0].can_send);
        let bob_msgs0 = bob
            .read_channel_messages(repo_id, Some(&priv_id))
            .await
            .unwrap();
        assert_eq!(bob_msgs0.len(), 1);
        assert_eq!(bob_msgs0[0].message, "gizli-epoch0");

        // Carol does NOT see the private channel, gets empty messages, and cannot send.
        assert!(carol
            .list_private_channels(repo_id)
            .await
            .unwrap()
            .is_empty());
        assert!(!carol
            .list_channels(repo_id)
            .await
            .unwrap()
            .iter()
            .any(|c| c.id == priv_id));
        assert!(carol
            .read_channel_messages(repo_id, Some(&priv_id))
            .await
            .unwrap()
            .is_empty());
        assert!(carol
            .send_channel_message(repo_id, &priv_id, "carol-sneak")
            .await
            .is_err());

        // Public channel stays clean (zero private messages leaked).
        assert!(owner
            .read_channel_messages(repo_id, Some("genel"))
            .await
            .unwrap()
            .is_empty());

        // Rotate to epoch 1: remove Bob, add Carol.
        let rotated = owner
            .update_private_channel_members(
                repo_id,
                &priv_id,
                &[owner_hash.clone(), carol_hash.clone()],
                None,
                None,
            )
            .await
            .unwrap();
        assert_eq!(rotated.channel_epoch, 1);
        owner
            .send_channel_message(repo_id, &priv_id, "gizli-epoch1")
            .await
            .unwrap();

        if !hosted {
            bob.sync_p2p_repo(repo_id).await.unwrap();
            carol.sync_p2p_repo(repo_id).await.unwrap();
        } else {
            bob.fetch_repo(repo_id).await.unwrap();
            carol.fetch_repo(repo_id).await.unwrap();
        }

        // Carol (FromJoin) sees epoch 1 ONLY (NOT epoch 0).
        let carol_msgs = carol
            .read_channel_messages(repo_id, Some(&priv_id))
            .await
            .unwrap();
        assert_eq!(
            carol_msgs
                .iter()
                .map(|m| m.message.as_str())
                .collect::<Vec<_>>(),
            vec!["gizli-epoch1"]
        );

        // Bob cannot read epoch 1 and cannot send after removal.
        let bob_msgs1 = bob
            .read_channel_messages(repo_id, Some(&priv_id))
            .await
            .unwrap();
        assert_eq!(
            bob_msgs1
                .iter()
                .map(|m| m.message.as_str())
                .collect::<Vec<_>>(),
            vec!["gizli-epoch0"]
        );
        assert!(bob
            .send_channel_message(repo_id, &priv_id, "bob-after-removal")
            .await
            .is_err());

        // Auto-rotation on project-level revoke_member(Carol).
        owner.revoke_member(repo_id, &carol_hash).await.unwrap();
        let after_revoke = owner.list_private_channels(repo_id).await.unwrap();
        assert_eq!(after_revoke[0].channel_epoch, 2);
        owner
            .send_channel_message(repo_id, &priv_id, "post-revoke-secret")
            .await
            .unwrap();
        if !hosted {
            let _ = carol.sync_p2p_repo(repo_id).await;
        }
        let owner_msgs = owner
            .read_channel_messages(repo_id, Some(&priv_id))
            .await
            .unwrap();
        assert_eq!(
            owner_msgs
                .iter()
                .map(|m| m.message.as_str())
                .collect::<Vec<_>>(),
            vec!["gizli-epoch0", "gizli-epoch1", "post-revoke-secret"]
        );

        // P2P .ngbak v2 offline restore + RecoveryKit-only PrivateChannelLedger unwrap.
        if !hosted {
            let archive = t.path().join("priv.ngbak");
            let kit_path = t.path().join("owner.ngkit");
            let pass = "correct horse battery staple";
            owner.export_recovery_kit(pass, &kit_path).unwrap();
            owner.export_cold_backup(repo_id, &archive).await.unwrap();

            let restored = DesktopBackend::new(
                t.path().join("restored"),
                owner_vault.clone(),
                Arc::new(AllowAllGate),
            )
            .with_p2p_loopback();
            restored
                .restore_cold_backup(&archive, &kit_path, pass, &t.path().join("r"))
                .await
                .unwrap();

            let restored_privs = restored.list_private_channels(repo_id).await.unwrap();
            assert_eq!(restored_privs.len(), 1);
            assert_eq!(restored_privs[0].title, "Gizli Tasarım");
            assert_eq!(restored_privs[0].channel_epoch, 2);
            let restored_msgs = restored
                .read_channel_messages(repo_id, Some(&priv_id))
                .await
                .unwrap();
            assert_eq!(
                restored_msgs
                    .iter()
                    .map(|m| m.message.as_str())
                    .collect::<Vec<_>>(),
                vec!["gizli-epoch0", "gizli-epoch1", "post-revoke-secret"]
            );

            // Verify direct offline RecoveryKit-only unwrap straight from the .ngbak v2 archive
            // (zero original device KEM needed for either outer SocialEpochKeys or inner ChannelEpochKeys).
            let kit_bytes = std::fs::read(&kit_path).unwrap();
            let recovered_root = RecoveryKit::open(&kit_bytes, pass).unwrap();
            let v2_archive = ng_core::backup::ColdBackupArchiveV2::read(&archive).unwrap();
            let mut social_keys = std::collections::HashMap::new();
            for ep in &v2_archive.epochs {
                if let Ok((_, soc, _, soc_hist)) =
                    ng_crypto::unwrap_epoch_keys_for_member(ep, &recovered_root.recovery_kem)
                {
                    social_keys.insert(soc.epoch, soc);
                    for h in soc_hist {
                        social_keys.entry(h.epoch).or_insert(h);
                    }
                }
            }
            let mut raw_feed = Vec::new();
            for entry in v2_archive.journal {
                if let ng_core::backup::ArchivedRecord::Control(bytes) = entry {
                    if let Ok(ng_p2p::Record::Social(m)) =
                        postcard::from_bytes::<ng_p2p::Record>(&bytes)
                    {
                        let ev = &m.event;
                        let ep = &v2_archive.epochs[ev.epoch as usize];
                        let member = ep
                            .members
                            .iter()
                            .find(|mb| mb.user_pubkey_hash == m.stream().author_pubkey_hash)
                            .unwrap();
                        let dev_vk = &member
                            .devices
                            .iter()
                            .find(|d| d.device_id == m.stream().device_id)
                            .unwrap()
                            .signing_vk;
                        if let Some(payload) = ng_social::verify_and_decrypt_event(
                            ev,
                            &social_keys,
                            dev_vk,
                            ev.prev_event_hash,
                        )
                        .unwrap()
                        {
                            raw_feed.push(ng_core::DecryptedFeedItem {
                                event_hash: ev.event_hash(),
                                epoch: ev.epoch,
                                seq: ev.seq,
                                author_pubkey_hash: ev.author_pubkey_hash,
                                payload,
                            });
                        }
                    }
                }
            }
            let rec_ledger = PrivateChannelLedger::from_feed(
                repo_id,
                &v2_archive.epochs,
                &raw_feed,
                &[&recovered_root.recovery_kem],
            );
            let rec_ch = rec_ledger.channels.get(&priv_id).unwrap();
            assert_eq!(rec_ch.metadata.as_ref().unwrap().title, "Gizli Tasarım");
            assert_eq!(rec_ch.current_epoch, 2);
            assert_eq!(
                rec_ch
                    .messages
                    .iter()
                    .map(|m| m.message.as_str())
                    .collect::<Vec<_>>(),
                vec!["gizli-epoch0", "gizli-epoch1", "post-revoke-secret"]
            );

            restored.shutdown_p2p().await.unwrap();
            owner.shutdown_p2p().await.unwrap();
            bob.shutdown_p2p().await.unwrap();
            carol.shutdown_p2p().await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encrypted_attachments_chunks_mime_isolation_quota_and_backup() {
    // Minimal valid 1x1 transparent PNG (magic header + IHDR + IDAT + IEND).
    let valid_png: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1F,
        0x15, 0xC4, 0x89, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0xF8,
        0xCF, 0xC0, 0xF0, 0x1F, 0x00, 0x05, 0x00, 0x01, 0xFF, 0x89, 0x99, 0x3D, 0x1D, 0x00, 0x00,
        0x00, 0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];
    let spoof_svg =
        b"<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert('xss')</script></svg>";
    let big_log: Vec<u8> = (0..1_500_000usize).map(|i| b'A' + (i % 26) as u8).collect();

    for hosted in [false, true] {
        let t = TempDir::new().unwrap();
        let (owner, owner_vault) = make_backend(t.path().join("owner"));
        let (bob, _) = make_backend(t.path().join("bob"));
        let (carol, _) = make_backend(t.path().join("carol"));
        let (owner, bob, carol) = if hosted {
            (owner, bob, carol)
        } else {
            (
                owner.with_p2p_loopback(),
                bob.with_p2p_loopback(),
                carol.with_p2p_loopback(),
            )
        };
        let mut _server = None;
        let server_db_path = t.path().join("db.sqlite");
        let blob_dir = t.path().join("blobs");
        let repo_id = if hosted {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let router = ng_server::build_router(ng_server::ServerConfig {
                bind_addr: addr,
                db_url: format!("sqlite://{}", server_db_path.display()),
                blob_dir: blob_dir.clone(),
                registration_invite_code: None,
            })
            .await
            .unwrap();
            _server = Some(tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap()
            }));
            let url = format!("http://{addr}");
            owner.init_identity(&url, None).await.unwrap();
            bob.init_identity(&url, None).await.unwrap();
            carol.init_identity(&url, None).await.unwrap();
            owner
                .init_repo(&t.path().join("a"), "Attach", default_full_policy())
                .await
                .unwrap()
                .repo_id
        } else {
            owner.init_identity_p2p().await.unwrap();
            bob.init_identity_p2p().await.unwrap();
            carol.init_identity_p2p().await.unwrap();
            owner
                .init_repo_p2p(&t.path().join("a"), "Attach", default_full_policy())
                .await
                .unwrap()
                .repo_id
        };

        let owner_hash = owner
            .get_overview()
            .await
            .unwrap()
            .identity
            .unwrap()
            .pubkey_hash;
        let bob_bundle = bob.export_invite_bundle(None).unwrap();
        let bob_hash = bob
            .get_overview()
            .await
            .unwrap()
            .identity
            .unwrap()
            .pubkey_hash;
        let carol_bundle = carol.export_invite_bundle(None).unwrap();

        owner
            .invite_member(repo_id, &bob_bundle, Role::Member)
            .await
            .unwrap();
        owner
            .invite_member(repo_id, &carol_bundle, Role::Member)
            .await
            .unwrap();
        if hosted {
            bob.clone_repo(repo_id, &t.path().join("b")).await.unwrap();
            carol
                .clone_repo(repo_id, &t.path().join("c"))
                .await
                .unwrap();
        } else {
            let ticket = owner.get_repo_p2p_ticket(repo_id, None).await.unwrap();
            bob.clone_repo_p2p(&ticket, &t.path().join("b"))
                .await
                .unwrap();
            carol
                .clone_repo_p2p(&ticket, &t.path().join("c"))
                .await
                .unwrap();
        }

        let input_dir = t.path().join("inputs");
        std::fs::create_dir_all(&input_dir).unwrap();
        let png_path = input_dir.join("sample.png");
        let svg_path = input_dir.join("spoof.png");
        let log_path = input_dir.join("big.log");
        std::fs::write(&png_path, valid_png).unwrap();
        std::fs::write(&svg_path, spoof_svg).unwrap();
        std::fs::write(&log_path, &big_log).unwrap();

        // 1. Public channel: PNG previewable, spoofed SVG blocked, 1.5 MiB multi-chunk log roundtrips.
        let png_res = owner
            .send_attachment(repo_id, "genel", &png_path, "Ekran")
            .await
            .unwrap();
        assert!(png_res.attachments[0].previewable);
        assert_eq!(png_res.attachments[0].mime, "image/png");
        let png_id = png_res.attachments[0].attachment_id;

        let svg_res = owner
            .send_attachment(repo_id, "genel", &svg_path, "Sahte")
            .await
            .unwrap();
        assert!(!svg_res.attachments[0].previewable);
        assert_eq!(svg_res.attachments[0].mime, "application/octet-stream");
        let svg_id = svg_res.attachments[0].attachment_id;

        let log_res = owner
            .send_attachment(repo_id, "genel", &log_path, "Buyuk log")
            .await
            .unwrap();
        let log_id = log_res.attachments[0].attachment_id;

        if !hosted {
            bob.sync_p2p_repo(repo_id).await.unwrap();
            carol.sync_p2p_repo(repo_id).await.unwrap();
        } else {
            bob.fetch_repo(repo_id).await.unwrap();
            carol.fetch_repo(repo_id).await.unwrap();
        }

        let png_preview = bob.get_attachment_preview(repo_id, png_id).await.unwrap();
        assert!(png_preview.previewable);
        assert!(png_preview
            .data_url
            .as_deref()
            .unwrap()
            .starts_with("data:image/png;base64,"));

        let svg_preview = bob.get_attachment_preview(repo_id, svg_id).await.unwrap();
        assert!(!svg_preview.previewable);
        assert!(svg_preview.data_url.is_none());

        // Safe save verifies full multi-chunk plaintext and refuses silent overwrite.
        let save_dest = t.path().join("saved.log");
        let saved = bob
            .save_attachment(repo_id, log_id, &save_dest, false)
            .await
            .unwrap();
        assert_eq!(saved.byte_len, big_log.len() as u64);
        assert_eq!(std::fs::read(&save_dest).unwrap(), big_log);
        assert!(bob
            .save_attachment(repo_id, log_id, &save_dest, false)
            .await
            .is_err());

        // 2. Private-channel attachment isolation: Bob (in) previews/saves; Carol (out) denied.
        let priv_ch = owner
            .create_private_channel(
                repo_id,
                "Gizli Ekler",
                "Sadece çekirdek",
                &[owner_hash, bob_hash],
                Some("from_join"),
            )
            .await
            .unwrap();
        let priv_res = owner
            .send_attachment(repo_id, &priv_ch.id, &png_path, "gizli-ek-aciklama")
            .await
            .unwrap();
        let priv_att_id = priv_res.attachments[0].attachment_id;

        if !hosted {
            bob.sync_p2p_repo(repo_id).await.unwrap();
            carol.sync_p2p_repo(repo_id).await.unwrap();
        } else {
            bob.fetch_repo(repo_id).await.unwrap();
            carol.fetch_repo(repo_id).await.unwrap();
        }

        let bob_priv_prev = bob
            .get_attachment_preview(repo_id, priv_att_id)
            .await
            .unwrap();
        assert!(bob_priv_prev.previewable);
        assert!(carol
            .get_attachment_preview(repo_id, priv_att_id)
            .await
            .is_err());
        assert!(carol
            .save_attachment(repo_id, priv_att_id, &t.path().join("nope.png"), false)
            .await
            .is_err());

        // Blind server / P2P DB contains zero plaintext caption or SVG/log payload.
        if hosted {
            let db_bytes = std::fs::read(&server_db_path).unwrap();
            assert!(!db_bytes
                .windows(b"gizli-ek-aciklama".len())
                .any(|w| w == b"gizli-ek-aciklama"));
            assert!(!db_bytes
                .windows(b"alert('xss')".len())
                .any(|w| w == b"alert('xss')"));
        }

        // 3. P2P .ngbak v2 offline cold backup preserves attachment chunks & decrypts after restore.
        if !hosted {
            let archive = t.path().join("att.ngbak");
            let kit = t.path().join("owner.ngkit");
            let pass = "correct horse battery staple";
            owner.export_recovery_kit(pass, &kit).unwrap();
            owner.export_cold_backup(repo_id, &archive).await.unwrap();
            let restored = DesktopBackend::new(
                t.path().join("restored"),
                owner_vault.clone(),
                Arc::new(AllowAllGate),
            )
            .with_p2p_loopback();
            restored
                .restore_cold_backup(&archive, &kit, pass, &t.path().join("r"))
                .await
                .unwrap();
            let restored_log = t.path().join("restored.log");
            restored
                .save_attachment(repo_id, log_id, &restored_log, false)
                .await
                .unwrap();
            assert_eq!(std::fs::read(&restored_log).unwrap(), big_log);
            let restored_priv_prev = restored
                .get_attachment_preview(repo_id, priv_att_id)
                .await
                .unwrap();
            assert!(restored_priv_prev.previewable);

            restored.shutdown_p2p().await.unwrap();
            owner.shutdown_p2p().await.unwrap();
            bob.shutdown_p2p().await.unwrap();
            carol.shutdown_p2p().await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn signed_raster_avatars_and_honest_member_activity() {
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

    let mut dirty_meta = png_chunk(b"tEXt", b"Author\0AVATAR_EXIF_SECRET");
    dirty_meta.extend_from_slice(&png_chunk(b"eXIf", b"Exif\0\0GPS"));
    let dirty_png = build_png(64, 64, &dirty_meta);
    let too_wide_png = build_png(513, 64, &[]);
    let svg_spoof = b"<svg xmlns=\"http://www.w3.org/2000/svg\"></svg>";

    for hosted in [false, true] {
        let t = TempDir::new().unwrap();
        let (owner, owner_vault) = make_backend(t.path().join("owner"));
        let (bob, _) = make_backend(t.path().join("bob"));
        let (owner, bob) = if hosted {
            (owner, bob)
        } else {
            (owner.with_p2p_loopback(), bob.with_p2p_loopback())
        };
        let mut _server = None;
        let server_db_path = t.path().join("db.sqlite");
        let repo_id = if hosted {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let router = ng_server::build_router(ng_server::ServerConfig {
                bind_addr: addr,
                db_url: format!("sqlite://{}", server_db_path.display()),
                blob_dir: t.path().join("blobs"),
                registration_invite_code: None,
            })
            .await
            .unwrap();
            _server = Some(tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap()
            }));
            let url = format!("http://{addr}");
            owner.init_identity(&url, None).await.unwrap();
            bob.init_identity(&url, None).await.unwrap();
            owner
                .init_repo(&t.path().join("a"), "Avatars", default_full_policy())
                .await
                .unwrap()
                .repo_id
        } else {
            owner.init_identity_p2p().await.unwrap();
            bob.init_identity_p2p().await.unwrap();
            owner
                .init_repo_p2p(&t.path().join("a"), "Avatars", default_full_policy())
                .await
                .unwrap()
                .repo_id
        };

        let owner_hash = owner
            .get_overview()
            .await
            .unwrap()
            .identity
            .unwrap()
            .pubkey_hash;
        let bob_bundle = bob.export_invite_bundle(None).unwrap();
        let bob_hash = bob
            .get_overview()
            .await
            .unwrap()
            .identity
            .unwrap()
            .pubkey_hash;
        owner
            .invite_member(repo_id, &bob_bundle, Role::Member)
            .await
            .unwrap();
        if hosted {
            bob.clone_repo(repo_id, &t.path().join("b")).await.unwrap();
        } else {
            let ticket = owner.get_repo_p2p_ticket(repo_id, None).await.unwrap();
            bob.clone_repo_p2p(&ticket, &t.path().join("b"))
                .await
                .unwrap();
        }

        // Before any event: honest activity is None and active_p2p_peer is false.
        let initial_activity = owner.list_member_activity(repo_id).await.unwrap();
        let bob_initial = initial_activity
            .iter()
            .find(|a| a.user_pubkey_hash == bob_hash)
            .unwrap();
        assert!(bob_initial.last_verified_event_unix.is_none());
        assert!(!bob_initial.active_p2p_peer);

        let inputs = t.path().join("inputs");
        std::fs::create_dir_all(&inputs).unwrap();
        let avatar_path = inputs.join("avatar.png");
        let wide_path = inputs.join("wide.png");
        let svg_path = inputs.join("spoof.png");
        let huge_path = inputs.join("huge.png");
        std::fs::write(&avatar_path, &dirty_png).unwrap();
        std::fs::write(&wide_path, &too_wide_png).unwrap();
        std::fs::write(&svg_path, svg_spoof).unwrap();
        std::fs::write(&huge_path, vec![0u8; ng_crypto::MAX_AVATAR_BYTES + 1]).unwrap();

        // Reject oversized dimension, oversized bytes, and SVG.
        assert!(owner
            .set_profile_avatar(repo_id, Some(&wide_path))
            .await
            .is_err());
        assert!(owner
            .set_profile_avatar(repo_id, Some(&huge_path))
            .await
            .is_err());
        assert!(owner
            .set_profile_avatar(repo_id, Some(&svg_path))
            .await
            .is_err());

        // Upload valid PNG containing tEXt + eXIf; verify stripped on peer and zero plaintext on server.
        let uploaded = owner
            .set_profile_avatar(repo_id, Some(&avatar_path))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((uploaded.width, uploaded.height), (64, 64));
        assert!(uploaded.data_url.starts_with("data:image/png;base64,"));

        if !hosted {
            bob.sync_p2p_repo(repo_id).await.unwrap();
        } else {
            bob.fetch_repo(repo_id).await.unwrap();
            let db_bytes = std::fs::read(&server_db_path).unwrap();
            assert!(!db_bytes
                .windows(b"AVATAR_EXIF_SECRET".len())
                .any(|w| w == b"AVATAR_EXIF_SECRET"));
        }

        let bob_avatars = bob.list_member_avatars(repo_id).await.unwrap();
        assert_eq!(bob_avatars.len(), 1);
        assert_eq!(bob_avatars[0].user_pubkey_hash, owner_hash);
        let decoded = base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            bob_avatars[0]
                .data_url
                .strip_prefix("data:image/png;base64,")
                .unwrap(),
        )
        .unwrap();
        assert!(!decoded
            .windows(b"AVATAR_EXIF_SECRET".len())
            .any(|w| w == b"AVATAR_EXIF_SECRET"));
        assert!(!decoded.windows(4).any(|w| w == b"eXIf"));

        // Activity now records verified event timestamp for owner.
        let act = bob.list_member_activity(repo_id).await.unwrap();
        let owner_act = act
            .iter()
            .find(|a| a.user_pubkey_hash == owner_hash)
            .unwrap();
        assert!(owner_act.last_verified_event_unix.is_some());
        assert!(!owner_act.active_p2p_peer);

        // P2P .ngbak v2 restore preserves avatar before clearing.
        if !hosted {
            let archive = t.path().join("avatar.ngbak");
            let kit = t.path().join("owner.ngkit");
            let pass = "correct horse battery staple";
            owner.export_recovery_kit(pass, &kit).unwrap();
            owner.export_cold_backup(repo_id, &archive).await.unwrap();
            let restored = DesktopBackend::new(
                t.path().join("restored"),
                owner_vault.clone(),
                Arc::new(AllowAllGate),
            )
            .with_p2p_loopback();
            restored
                .restore_cold_backup(&archive, &kit, pass, &t.path().join("r"))
                .await
                .unwrap();
            let res_avatars = restored.list_member_avatars(repo_id).await.unwrap();
            assert_eq!(res_avatars.len(), 1);
            assert_eq!(res_avatars[0].user_pubkey_hash, owner_hash);
            restored.shutdown_p2p().await.unwrap();
        }

        // Clearing avatar removes it from peer projection.
        assert!(owner
            .set_profile_avatar(repo_id, None)
            .await
            .unwrap()
            .is_none());
        if !hosted {
            bob.sync_p2p_repo(repo_id).await.unwrap();
        } else {
            bob.fetch_repo(repo_id).await.unwrap();
        }
        assert!(bob.list_member_avatars(repo_id).await.unwrap().is_empty());
        if !hosted {
            owner.shutdown_p2p().await.unwrap();
            bob.shutdown_p2p().await.unwrap();
        }
    }
}
