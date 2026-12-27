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

#[tokio::test]
async fn encrypted_channels_inline_commit_refs_review_bridge_safety_numbers_and_palette() {
    let server = TestServer::start().await;
    let tmp = TempDir::new().unwrap();
    let (alice, _av) = make_backend(tmp.path().join("alice-data"));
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
    let (alice, _) = make_backend(temp.path().join("alice-state"));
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
