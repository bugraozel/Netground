use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use ng_core::{
    AllowAllGate, ApprovalAction, CoreError, DenyAllGate, HumanApprovalGate, MemoryVault,
    NetgroundClient,
};
use ng_crypto::{
    CodeHistoryPolicy, EncryptedEnvelope, EpochBundle, HybridSigningKeypair, HybridVerifyingKey,
    RepoPolicy, SocialHistoryPolicy,
};
use ng_mcp::{
    AgentTier, AuditDecision, EncryptedAuditLog, McpError, McpPolicyStore, McpRouter, RequiredTier,
};
use ng_social::SignedSocialEvent;
use ng_sync::{SnapshotRecord, SyncError, SyncTransport};
use ng_vcs::{inspect_repo_status, EncryptedBlobChunk, SignedManifest};
use serde_json::json;
use tempfile::TempDir;
use uuid::Uuid;

#[derive(Default)]
struct MockServerState {
    identities: HashMap<[u8; 32], HybridVerifyingKey>,
    epochs: HashMap<Uuid, Vec<EpochBundle>>,
    blobs: HashMap<(Uuid, [u8; 32]), EncryptedBlobChunk>,
    manifests: HashMap<Uuid, Vec<SignedManifest>>,
    social: HashMap<Uuid, Vec<SignedSocialEvent>>,
    snapshots: HashMap<Uuid, Vec<SnapshotRecord>>,
}

#[derive(Clone)]
struct MockTransport {
    state: Arc<RwLock<MockServerState>>,
    calls: Arc<AtomicUsize>,
    authed_user: Arc<RwLock<Option<[u8; 32]>>>,
    fail_next_manifest_push: Arc<AtomicBool>,
}

impl MockTransport {
    fn new(state: Arc<RwLock<MockServerState>>) -> Self {
        Self {
            state,
            calls: Arc::new(AtomicUsize::new(0)),
            authed_user: Arc::new(RwLock::new(None)),
            fail_next_manifest_push: Arc::new(AtomicBool::new(false)),
        }
    }

    fn set_fail_next_manifest_push(&self, fail: bool) {
        self.fail_next_manifest_push.store(fail, Ordering::SeqCst);
    }

    fn reset_calls(&self) {
        self.calls.store(0, Ordering::SeqCst);
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn require_auth(&self) -> Result<[u8; 32], SyncError> {
        self.authed_user
            .read()
            .unwrap()
            .ok_or(SyncError::Unauthorized)
    }
}

#[async_trait]
impl SyncTransport for MockTransport {
    async fn register_identity(
        &self,
        pubkey_hash: [u8; 32],
        verifying_key: &HybridVerifyingKey,
        _invite_code: Option<&str>,
    ) -> Result<(), SyncError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.state
            .write()
            .unwrap()
            .identities
            .insert(pubkey_hash, verifying_key.clone());
        Ok(())
    }

    async fn authenticate(
        &self,
        pubkey_hash: [u8; 32],
        _signer: &HybridSigningKeypair,
    ) -> Result<String, SyncError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.authed_user.write().unwrap() = Some(pubkey_hash);
        Ok("mock-token".into())
    }

    async fn create_repo(&self, initial_epoch: &EpochBundle) -> Result<(), SyncError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.require_auth()?;
        self.state
            .write()
            .unwrap()
            .epochs
            .insert(initial_epoch.repo_id, vec![initial_epoch.clone()]);
        Ok(())
    }

    async fn push_epoch(
        &self,
        expected_epoch: u64,
        next_epoch: &EpochBundle,
    ) -> Result<(), SyncError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.require_auth()?;
        let mut st = self.state.write().unwrap();
        let epochs = st
            .epochs
            .get_mut(&next_epoch.repo_id)
            .ok_or(SyncError::NotFound)?;
        let current = epochs.last().map(|e| e.epoch).unwrap_or(0);
        if expected_epoch != current {
            return Err(SyncError::ConflictRequiresFetch {
                server_seq: current,
            });
        }
        epochs.push(next_epoch.clone());
        Ok(())
    }

    async fn fetch_epochs(
        &self,
        repo_id: Uuid,
        since_epoch: u64,
    ) -> Result<Vec<EpochBundle>, SyncError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.require_auth()?;
        let st = self.state.read().unwrap();
        let epochs = st.epochs.get(&repo_id).ok_or(SyncError::NotFound)?;
        Ok(epochs
            .iter()
            .filter(|e| e.epoch >= since_epoch)
            .cloned()
            .collect())
    }

    async fn upload_blobs(
        &self,
        repo_id: Uuid,
        blobs: &[EncryptedBlobChunk],
    ) -> Result<(), SyncError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.require_auth()?;
        let mut st = self.state.write().unwrap();
        for blob in blobs {
            st.blobs.insert((repo_id, blob.blob_id), blob.clone());
        }
        Ok(())
    }

    async fn download_blobs(
        &self,
        repo_id: Uuid,
        blob_ids: &[[u8; 32]],
    ) -> Result<Vec<EncryptedBlobChunk>, SyncError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.require_auth()?;
        let st = self.state.read().unwrap();
        let mut out = Vec::with_capacity(blob_ids.len());
        for id in blob_ids {
            let chunk = st
                .blobs
                .get(&(repo_id, *id))
                .cloned()
                .ok_or(SyncError::NotFound)?;
            out.push(chunk);
        }
        Ok(out)
    }

    async fn push_manifest_cas(
        &self,
        expected_seq: u64,
        manifest: &SignedManifest,
    ) -> Result<(), SyncError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.require_auth()?;
        if self.fail_next_manifest_push.swap(false, Ordering::SeqCst) {
            return Err(SyncError::Network("simulated outage".into()));
        }
        let mut st = self.state.write().unwrap();
        let list = st.manifests.entry(manifest.repo_id).or_default();
        let current = list.last().map(|m| m.seq).unwrap_or(0);
        if expected_seq != current {
            return Err(SyncError::ConflictRequiresFetch {
                server_seq: current,
            });
        }
        list.push(manifest.clone());
        Ok(())
    }

    async fn fetch_latest_manifest(
        &self,
        repo_id: Uuid,
    ) -> Result<Option<SignedManifest>, SyncError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.require_auth()?;
        let st = self.state.read().unwrap();
        Ok(st
            .manifests
            .get(&repo_id)
            .and_then(|list| list.last().cloned()))
    }

    async fn push_social_event(
        &self,
        expected_seq: u64,
        event: &SignedSocialEvent,
    ) -> Result<(), SyncError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.require_auth()?;
        let mut st = self.state.write().unwrap();
        let list = st.social.entry(event.repo_id).or_default();
        let current = list.last().map(|e| e.seq).unwrap_or(0);
        if expected_seq != current {
            return Err(SyncError::ConflictRequiresFetch {
                server_seq: current,
            });
        }
        list.push(event.clone());
        Ok(())
    }

    async fn fetch_social_events(
        &self,
        repo_id: Uuid,
        since_seq: u64,
    ) -> Result<Vec<SignedSocialEvent>, SyncError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.require_auth()?;
        let st = self.state.read().unwrap();
        Ok(st
            .social
            .get(&repo_id)
            .map(|list| list.iter().filter(|e| e.seq > since_seq).cloned().collect())
            .unwrap_or_default())
    }

    async fn create_snapshot(
        &self,
        repo_id: Uuid,
        manifest_seq: u64,
        label_encrypted: &EncryptedEnvelope,
    ) -> Result<SnapshotRecord, SyncError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.require_auth()?;
        let rec = SnapshotRecord {
            snapshot_id: Uuid::new_v4(),
            repo_id,
            manifest_seq,
            created_at_unix: 1_766_607_000,
            label_encrypted: label_encrypted.clone(),
        };
        self.state
            .write()
            .unwrap()
            .snapshots
            .entry(repo_id)
            .or_default()
            .push(rec.clone());
        Ok(rec)
    }

    async fn list_snapshots(&self, repo_id: Uuid) -> Result<Vec<SnapshotRecord>, SyncError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.require_auth()?;
        let st = self.state.read().unwrap();
        Ok(st.snapshots.get(&repo_id).cloned().unwrap_or_default())
    }
}

struct CountingGate {
    allow: AtomicBool,
    calls: AtomicUsize,
}

impl CountingGate {
    fn new(allow: bool) -> Self {
        Self {
            allow: AtomicBool::new(allow),
            calls: AtomicUsize::new(0),
        }
    }

    fn set_allow(&self, allow: bool) {
        self.allow.store(allow, Ordering::SeqCst);
    }

    fn reset(&self) {
        self.calls.store(0, Ordering::SeqCst);
    }

    fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl HumanApprovalGate for CountingGate {
    async fn request_approval(&self, _action: &ApprovalAction) -> Result<bool, CoreError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.allow.load(Ordering::SeqCst))
    }
}

struct TestEnv {
    _tmp: TempDir,
    state_dir: std::path::PathBuf,
    repo_a_dir: std::path::PathBuf,
    repo_b_dir: std::path::PathBuf,
    repo_a_id: Uuid,
    repo_b_id: Uuid,
    transport: MockTransport,
    vault: Arc<MemoryVault>,
    policy: Arc<McpPolicyStore>,
    audit: Arc<EncryptedAuditLog>,
}

async fn setup_env(strict_repo_a: bool) -> TestEnv {
    let tmp = TempDir::new().unwrap();
    let state_dir = tmp.path().join("state");
    let repo_a_dir = tmp.path().join("repo-a");
    let repo_b_dir = tmp.path().join("repo-b");
    std::fs::create_dir_all(&state_dir).unwrap();
    std::fs::create_dir_all(&repo_a_dir).unwrap();
    std::fs::create_dir_all(&repo_b_dir).unwrap();

    let server_state = Arc::new(RwLock::new(MockServerState::default()));
    let transport = MockTransport::new(server_state);
    let vault = Arc::new(MemoryVault::new());
    let client = NetgroundClient::new(
        transport.clone(),
        vault.clone(),
        Arc::new(AllowAllGate),
        &state_dir,
    );
    client.init_identity(None).await.unwrap();

    let policy_a = RepoPolicy {
        social_history: SocialHistoryPolicy::Full,
        code_history: CodeHistoryPolicy::Full,
        strict_human_presence: strict_repo_a,
    };
    let policy_b = RepoPolicy {
        social_history: SocialHistoryPolicy::Full,
        code_history: CodeHistoryPolicy::Full,
        strict_human_presence: false,
    };

    let info_a = client
        .init_repo(&repo_a_dir, "alpha-secret", policy_a)
        .await
        .unwrap();
    let info_b = client
        .init_repo(&repo_b_dir, "beta-hidden", policy_b)
        .await
        .unwrap();

    std::fs::write(repo_a_dir.join("README.md"), "hello v1\n").unwrap();
    std::fs::write(repo_b_dir.join("SECRET.txt"), "top secret\n").unwrap();

    let device = ng_core::SecretVault::load_device_identity(vault.as_ref())
        .unwrap()
        .unwrap();
    let policy = Arc::new(McpPolicyStore::new(&state_dir));
    let audit = Arc::new(EncryptedAuditLog::from_device(&state_dir, &device));

    TestEnv {
        _tmp: tmp,
        state_dir,
        repo_a_dir,
        repo_b_dir,
        repo_a_id: info_a.repo_id,
        repo_b_id: info_b.repo_id,
        transport,
        vault,
        policy,
        audit,
    }
}

#[tokio::test]
async fn router_exposes_exact_v1_tools_and_resource_templates() {
    let env = setup_env(false).await;
    let router = McpRouter::new(
        env.transport.clone(),
        env.vault.clone(),
        &env.state_dir,
        env.policy.clone(),
        env.audit.clone(),
        Arc::new(DenyAllGate),
    );

    let tool_names: Vec<&str> = router.list_tools().into_iter().map(|t| t.name).collect();
    assert_eq!(
        tool_names,
        vec![
            "netground_repo_list",
            "netground_repo_status",
            "netground_repo_diff",
            "netground_team_feed",
            "netground_fetch_updates",
            "netground_backup_list",
            "netground_draft_commit",
            "netground_commit_and_push",
            "netground_send_ping",
            "netground_backup_create",
        ]
    );

    let templates: Vec<&str> = router
        .list_resource_templates()
        .into_iter()
        .map(|t| t.uri_template)
        .collect();
    assert_eq!(
        templates,
        vec![
            "netground://repo/{repo_id}/feed",
            "netground://repo/{repo_id}/status",
        ]
    );
}

#[tokio::test]
async fn router_enforces_repo_allowlist_and_mandatory_approval_even_when_strict_mode_is_off() {
    let env = setup_env(false).await;
    // Grant "codex" WriteGuarded ONLY on repo_a (strict_human_presence == false).
    env.policy
        .grant_repo("codex", env.repo_a_id, AgentTier::WriteGuarded)
        .unwrap();

    // 1. Check DenyAllGate first (strict_human_presence == false MUST STILL prompt and block).
    let deny_gate = Arc::new(CountingGate::new(false));
    let router_deny = McpRouter::new(
        env.transport.clone(),
        env.vault.clone(),
        &env.state_dir,
        env.policy.clone(),
        env.audit.clone(),
        deny_gate.clone(),
    );

    // list_resources and netground_repo_list MUST return ONLY repo_a (never repo_b!).
    let resources = router_deny.list_resources("codex").unwrap();
    let uris: Vec<&str> = resources.iter().map(|r| r.uri.as_str()).collect();
    assert!(uris.contains(&"netground://repos"));
    assert!(uris.contains(&format!("netground://repo/{}/status", env.repo_a_id).as_str()));
    assert!(uris.contains(&format!("netground://repo/{}/feed", env.repo_a_id).as_str()));
    assert!(!uris.iter().any(|u| u.contains(&env.repo_b_id.to_string())));

    let listed = router_deny
        .call_tool("codex", "netground_repo_list", json!({}))
        .await
        .unwrap();
    let listed_str = listed.to_string();
    assert!(listed_str.contains(&env.repo_a_id.to_string()));
    assert!(!listed_str.contains(&env.repo_b_id.to_string()));
    assert!(!listed_str.contains("beta-hidden"));

    let repos_res = router_deny
        .read_resource("codex", "netground://repos")
        .await
        .unwrap();
    assert!(repos_res.to_string().contains(&env.repo_a_id.to_string()));
    assert!(!repos_res.to_string().contains(&env.repo_b_id.to_string()));

    // Every tool and resource on unlisted repo_b MUST return AccessDenied + BlockedByPolicy audit.
    let denied_tool_calls = [
        ("netground_repo_status", json!({ "repo_id": env.repo_b_id })),
        ("netground_repo_diff", json!({ "repo_id": env.repo_b_id })),
        ("netground_team_feed", json!({ "repo_id": env.repo_b_id })),
        (
            "netground_fetch_updates",
            json!({ "repo_id": env.repo_b_id }),
        ),
        ("netground_backup_list", json!({ "repo_id": env.repo_b_id })),
        (
            "netground_draft_commit",
            json!({ "repo_id": env.repo_b_id, "message": "sneak" }),
        ),
        (
            "netground_commit_and_push",
            json!({ "repo_id": env.repo_b_id, "commit_message": "sneak" }),
        ),
        (
            "netground_send_ping",
            json!({ "repo_id": env.repo_b_id, "message": "sneak" }),
        ),
        (
            "netground_backup_create",
            json!({ "repo_id": env.repo_b_id, "label": "sneak" }),
        ),
        (
            "netground_unknown_admin",
            json!({ "repo_id": env.repo_a_id }),
        ),
    ];
    for (tool, args) in denied_tool_calls {
        let before = env.audit.read_all().unwrap().len();
        let err = router_deny
            .call_tool("codex", tool, args)
            .await
            .unwrap_err();
        assert!(
            matches!(err, McpError::AccessDenied(_)),
            "expected AccessDenied for {tool}, got {err:?}"
        );
        let entries = env.audit.read_all().unwrap();
        assert_eq!(entries.len(), before + 1);
        assert_eq!(
            entries.last().unwrap().decision,
            AuditDecision::BlockedByPolicy
        );
    }

    // Random ungranted repo_id must also return AccessDenied (no existence probing).
    let phantom = Uuid::new_v4();
    let err = router_deny
        .call_tool(
            "codex",
            "netground_repo_status",
            json!({ "repo_id": phantom }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, McpError::AccessDenied(_)));

    // Resources on repo_b and unknown resource URI must fail closed + audit BlockedByPolicy.
    for uri in [
        format!("netground://repo/{}/status", env.repo_b_id),
        format!("netground://repo/{}/feed", env.repo_b_id),
        "netground://admin/keys".to_owned(),
    ] {
        let before = env.audit.read_all().unwrap().len();
        let err = router_deny.read_resource("codex", &uri).await.unwrap_err();
        assert!(
            matches!(err, McpError::AccessDenied(_)),
            "expected AccessDenied for {uri}, got {err:?}"
        );
        let entries = env.audit.read_all().unwrap();
        assert_eq!(entries.len(), before + 1);
        assert_eq!(
            entries.last().unwrap().decision,
            AuditDecision::BlockedByPolicy
        );
    }

    // With DenyAllGate on repo_a (strict_human_presence == false):
    // ALL WriteGuarded tools MUST abort BEFORE committing/signing/calling transport + DeniedByHuman.
    for (tool, args) in [
        (
            "netground_commit_and_push",
            json!({
                "repo_id": env.repo_a_id,
                "commit_message": "should not commit",
                "ping_message": "should not ping"
            }),
        ),
        (
            "netground_send_ping",
            json!({
                "repo_id": env.repo_a_id,
                "message": "should not send"
            }),
        ),
        (
            "netground_backup_create",
            json!({
                "repo_id": env.repo_a_id,
                "label": "should not backup"
            }),
        ),
    ] {
        deny_gate.reset();
        env.transport.reset_calls();
        let before = env.audit.read_all().unwrap().len();
        let err = router_deny
            .call_tool("codex", tool, args)
            .await
            .unwrap_err();
        assert!(
            matches!(err, McpError::ApprovalDenied),
            "expected ApprovalDenied for {tool}, got {err:?}"
        );
        assert_eq!(
            deny_gate.count(),
            1,
            "{tool} must invoke approval gate once"
        );
        assert_eq!(
            env.transport.call_count(),
            0,
            "{tool} must NOT contact transport when denied"
        );
        let entries = env.audit.read_all().unwrap();
        assert_eq!(entries.len(), before + 1);
        assert_eq!(
            entries.last().unwrap().decision,
            AuditDecision::DeniedByHuman
        );
    }
    // Confirm no commit was created in repo_a when netground_commit_and_push was denied.
    let status_after_deny = inspect_repo_status(&env.repo_a_dir).unwrap();
    assert!(status_after_deny.head_oid.is_none());
    assert_eq!(status_after_deny.untracked, vec!["README.md".to_owned()]);

    // 2. With AllowAllGate (still counted!): commit + push + ping + feed + backup end-to-end.
    let allow_gate = Arc::new(CountingGate::new(true));
    let router_allow = McpRouter::new(
        env.transport.clone(),
        env.vault.clone(),
        &env.state_dir,
        env.policy.clone(),
        env.audit.clone(),
        allow_gate.clone(),
    );

    let before = env.audit.read_all().unwrap().len();
    let push_res = router_allow
        .call_tool(
            "codex",
            "netground_commit_and_push",
            json!({
                "repo_id": env.repo_a_id,
                "commit_message": "initial commit",
                "ping_message": "knk güncelledim"
            }),
        )
        .await
        .unwrap();
    assert_eq!(allow_gate.count(), 1);
    assert!(push_res["committed_oid"].as_str().is_some());
    assert_eq!(push_res["changed_files_count"], 1);
    assert_eq!(push_res["manifest_seq"], 1);
    assert_eq!(push_res["ping_seq"], 1);
    let entries = env.audit.read_all().unwrap();
    assert_eq!(entries.len(), before + 1);
    assert_eq!(entries.last().unwrap().decision, AuditDecision::Approved);

    // Team feed tool and resource both return the decrypted "knk güncelledim" ping.
    let feed = router_allow
        .call_tool(
            "codex",
            "netground_team_feed",
            json!({ "repo_id": env.repo_a_id }),
        )
        .await
        .unwrap();
    assert!(feed.to_string().contains("knk güncelledim"));
    let feed_res = router_allow
        .read_resource("codex", &format!("netground://repo/{}/feed", env.repo_a_id))
        .await
        .unwrap();
    assert!(feed_res.to_string().contains("knk güncelledim"));

    // Modify README.md and check status + diff tool + status resource.
    std::fs::write(env.repo_a_dir.join("README.md"), "hello v2\n").unwrap();
    let status = router_allow
        .call_tool(
            "codex",
            "netground_repo_status",
            json!({ "repo_id": env.repo_a_id }),
        )
        .await
        .unwrap();
    assert_eq!(status["worktree"]["modified"], json!(["README.md"]));
    let status_res = router_allow
        .read_resource(
            "codex",
            &format!("netground://repo/{}/status", env.repo_a_id),
        )
        .await
        .unwrap();
    assert_eq!(status_res["worktree"]["modified"], json!(["README.md"]));
    let diff = router_allow
        .call_tool(
            "codex",
            "netground_repo_diff",
            json!({ "repo_id": env.repo_a_id }),
        )
        .await
        .unwrap();
    let diff_text = diff["diff"].as_str().unwrap();
    assert!(diff_text.contains("-hello v1"));
    assert!(diff_text.contains("+hello v2"));

    // Send standalone ping.
    allow_gate.reset();
    let ping_res = router_allow
        .call_tool(
            "codex",
            "netground_send_ping",
            json!({ "repo_id": env.repo_a_id, "message": "second note" }),
        )
        .await
        .unwrap();
    assert_eq!(allow_gate.count(), 1);
    assert_eq!(ping_res["seq"], 2);
    assert_eq!(
        env.audit.read_all().unwrap().last().unwrap().decision,
        AuditDecision::Approved
    );

    // Fetch updates (non-mutating on worktree).
    let fetch_res = router_allow
        .call_tool(
            "codex",
            "netground_fetch_updates",
            json!({ "repo_id": env.repo_a_id }),
        )
        .await
        .unwrap();
    assert_eq!(fetch_res["manifest_seq"], 1);
    assert_eq!(
        std::fs::read_to_string(env.repo_a_dir.join("README.md")).unwrap(),
        "hello v2\n"
    );

    // Create backup + list backup.
    allow_gate.reset();
    let created = router_allow
        .call_tool(
            "codex",
            "netground_backup_create",
            json!({ "repo_id": env.repo_a_id, "label": "pre-release" }),
        )
        .await
        .unwrap();
    assert_eq!(allow_gate.count(), 1);
    assert_eq!(created["label"], "pre-release");
    assert_eq!(created["manifest_seq"], 1);
    assert_eq!(
        env.audit.read_all().unwrap().last().unwrap().decision,
        AuditDecision::Approved
    );

    let backups = router_allow
        .call_tool(
            "codex",
            "netground_backup_list",
            json!({ "repo_id": env.repo_a_id }),
        )
        .await
        .unwrap();
    assert_eq!(backups["snapshots"].as_array().unwrap().len(), 1);
    assert_eq!(
        backups["snapshots"][0]["snapshot_id"],
        created["snapshot_id"]
    );
    assert_eq!(
        env.audit.read_all().unwrap().last().unwrap().decision,
        AuditDecision::Allowed
    );
}

#[tokio::test]
async fn router_enforces_tier_boundaries_and_draft_commit_is_local_only() {
    let env = setup_env(false).await;
    env.policy
        .grant_repo("reader", env.repo_a_id, AgentTier::Read)
        .unwrap();
    env.policy
        .grant_repo("drafter", env.repo_a_id, AgentTier::Draft)
        .unwrap();

    // Configure local .git/config author on repo_a.
    let git_cfg = env.repo_a_dir.join(".git").join("config");
    std::fs::write(
        &git_cfg,
        "[user]\n\tname = Ada Lovelace\n\temail = ada@example.org\n",
    )
    .unwrap();

    let gate = Arc::new(CountingGate::new(true));
    let router = McpRouter::new(
        env.transport.clone(),
        env.vault.clone(),
        &env.state_dir,
        env.policy.clone(),
        env.audit.clone(),
        gate.clone(),
    );

    // Reader cannot Draft or WriteGuarded.
    for (tool, args) in [
        (
            "netground_draft_commit",
            json!({ "repo_id": env.repo_a_id, "message": "nope" }),
        ),
        (
            "netground_commit_and_push",
            json!({ "repo_id": env.repo_a_id, "commit_message": "nope" }),
        ),
        (
            "netground_send_ping",
            json!({ "repo_id": env.repo_a_id, "message": "nope" }),
        ),
        (
            "netground_backup_create",
            json!({ "repo_id": env.repo_a_id }),
        ),
    ] {
        let err = router.call_tool("reader", tool, args).await.unwrap_err();
        assert!(matches!(err, McpError::AccessDenied(_)), "{tool}: {err:?}");
    }

    // Drafter cannot WriteGuarded.
    for (tool, args) in [
        (
            "netground_commit_and_push",
            json!({ "repo_id": env.repo_a_id, "commit_message": "nope" }),
        ),
        (
            "netground_send_ping",
            json!({ "repo_id": env.repo_a_id, "message": "nope" }),
        ),
        (
            "netground_backup_create",
            json!({ "repo_id": env.repo_a_id }),
        ),
    ] {
        let err = router.call_tool("drafter", tool, args).await.unwrap_err();
        assert!(matches!(err, McpError::AccessDenied(_)), "{tool}: {err:?}");
    }

    // Empty commit message rejected cleanly and logged as Failed.
    let err = router
        .call_tool(
            "drafter",
            "netground_draft_commit",
            json!({ "repo_id": env.repo_a_id, "message": "   " }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, McpError::Protocol(_)), "unexpected: {err:?}");
    assert_eq!(
        env.audit.read_all().unwrap().last().unwrap().decision,
        AuditDecision::Failed
    );

    // Valid draft commit succeeds locally with ZERO network calls and NO approval prompt.
    env.transport.reset_calls();
    gate.reset();
    let draft = router
        .call_tool(
            "drafter",
            "netground_draft_commit",
            json!({ "repo_id": env.repo_a_id, "message": "draft only", "paths": ["README.md"] }),
        )
        .await
        .unwrap();
    assert_eq!(env.transport.call_count(), 0);
    assert_eq!(gate.count(), 0);
    assert_eq!(draft["pushed"], false);
    assert_eq!(draft["changed_files_count"], 1);
    assert_eq!(
        env.audit.read_all().unwrap().last().unwrap().decision,
        AuditDecision::Allowed
    );

    let repo = gix::open(&env.repo_a_dir).unwrap();
    let commit = repo.head_commit().unwrap();
    let author = commit.author().unwrap();
    assert_eq!(author.name, "Ada Lovelace");
    assert_eq!(author.email, "ada@example.org");
    assert!(env.repo_b_dir.join("SECRET.txt").exists());
}

#[tokio::test]
async fn full_project_grant_skips_approval_only_for_its_repo_and_until_revoked() {
    let env = setup_env(false).await;
    let tier: AgentTier = serde_json::from_str("\"project-full\"").unwrap();
    assert!(!tier.satisfies(RequiredTier::Admin));
    env.policy
        .grant_repo("antigravity", env.repo_a_id, tier)
        .unwrap();
    let gate = Arc::new(CountingGate::new(false));
    let router = McpRouter::new(
        env.transport.clone(),
        env.vault.clone(),
        &env.state_dir,
        env.policy.clone(),
        env.audit.clone(),
        gate.clone(),
    );
    assert!(matches!(
        router
            .call_tool(
                "antigravity",
                "netground_send_ping",
                json!({ "repo_id": env.repo_b_id, "message": "out of scope" })
            )
            .await,
        Err(McpError::AccessDenied(_))
    ));
    for (tool, args) in [
        (
            "netground_send_ping",
            json!({ "repo_id": env.repo_a_id, "message": "QA" }),
        ),
        (
            "netground_commit_and_push",
            json!({ "repo_id": env.repo_a_id, "commit_message": "QA commit" }),
        ),
        (
            "netground_backup_create",
            json!({ "repo_id": env.repo_a_id, "label": "QA backup" }),
        ),
    ] {
        router.call_tool("antigravity", tool, args).await.unwrap();
        assert_eq!(
            env.audit.read_all().unwrap().last().unwrap().decision,
            AuditDecision::Allowed
        );
    }
    assert_eq!(gate.count(), 0);
    env.policy
        .revoke_repo("antigravity", env.repo_a_id)
        .unwrap();
    assert!(matches!(
        router
            .call_tool(
                "antigravity",
                "netground_send_ping",
                json!({ "repo_id": env.repo_a_id, "message": "revoked" })
            )
            .await,
        Err(McpError::AccessDenied(_))
    ));
    assert_eq!(gate.count(), 0);
}

#[tokio::test]
async fn full_project_grant_preserves_mandatory_project_approval() {
    let env = setup_env(true).await;
    env.policy
        .grant_repo("antigravity", env.repo_a_id, AgentTier::ProjectFull)
        .unwrap();
    let gate = Arc::new(CountingGate::new(false));
    let router = McpRouter::new(
        env.transport.clone(),
        env.vault.clone(),
        &env.state_dir,
        env.policy.clone(),
        env.audit.clone(),
        gate.clone(),
    );
    let args = json!({ "repo_id": env.repo_a_id, "message": "QA" });
    assert!(matches!(
        router
            .call_tool("antigravity", "netground_send_ping", args.clone())
            .await,
        Err(McpError::ApprovalDenied)
    ));
    assert_eq!(gate.count(), 1);
    assert_eq!(
        env.audit.read_all().unwrap().last().unwrap().decision,
        AuditDecision::DeniedByHuman
    );

    gate.set_allow(true);
    router
        .call_tool("antigravity", "netground_send_ping", args)
        .await
        .unwrap();
    assert_eq!(gate.count(), 2);
    assert_eq!(
        env.audit.read_all().unwrap().last().unwrap().decision,
        AuditDecision::Approved
    );
}

#[tokio::test]
async fn router_prompts_exactly_once_when_strict_human_presence_is_on() {
    let env = setup_env(true).await;
    env.policy
        .grant_repo("claude", env.repo_a_id, AgentTier::WriteGuarded)
        .unwrap();

    let gate = Arc::new(CountingGate::new(true));
    let router = McpRouter::new(
        env.transport.clone(),
        env.vault.clone(),
        &env.state_dir,
        env.policy.clone(),
        env.audit.clone(),
        gate.clone(),
    );

    // Push with strict_human_presence = true must invoke gate EXACTLY once (not double-prompt).
    gate.reset();
    router
        .call_tool(
            "claude",
            "netground_commit_and_push",
            json!({
                "repo_id": env.repo_a_id,
                "commit_message": "strict push",
                "ping_message": "strict ping"
            }),
        )
        .await
        .unwrap();
    assert_eq!(gate.count(), 1);

    // Standalone send_ping with strict_human_presence = true must invoke gate EXACTLY once.
    gate.reset();
    router
        .call_tool(
            "claude",
            "netground_send_ping",
            json!({
                "repo_id": env.repo_a_id,
                "message": "strict note"
            }),
        )
        .await
        .unwrap();
    assert_eq!(gate.count(), 1);

    // Switching gate to deny aborts before calling transport.
    gate.set_allow(false);
    gate.reset();
    env.transport.reset_calls();
    let err = router
        .call_tool(
            "claude",
            "netground_send_ping",
            json!({
                "repo_id": env.repo_a_id,
                "message": "denied strict note"
            }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, McpError::ApprovalDenied));
    assert_eq!(gate.count(), 1);
    assert_eq!(env.transport.call_count(), 0);
}

#[tokio::test]
async fn router_uses_default_git_author_validates_paths_and_fails_closed_on_tampered_audit() {
    let env = setup_env(false).await;
    env.policy
        .grant_repo("codex", env.repo_a_id, AgentTier::WriteGuarded)
        .unwrap();

    // Ensure repo_a .git/config has no [user] section so fallback author is used.
    let git_cfg = env.repo_a_dir.join(".git").join("config");
    if git_cfg.exists() {
        std::fs::write(&git_cfg, "[core]\n\tbare = false\n").unwrap();
    }

    let gate = Arc::new(CountingGate::new(true));
    let router = McpRouter::new(
        env.transport.clone(),
        env.vault.clone(),
        &env.state_dir,
        env.policy.clone(),
        env.audit.clone(),
        gate.clone(),
    );

    // Draft commit falls back to default Netground author.
    router
        .call_tool(
            "codex",
            "netground_draft_commit",
            json!({ "repo_id": env.repo_a_id, "message": "fallback author" }),
        )
        .await
        .unwrap();
    let repo = gix::open(&env.repo_a_dir).unwrap();
    let commit = repo.head_commit().unwrap();
    let author = commit.author().unwrap();
    assert_eq!(author.name, "Netground User");
    assert_eq!(author.email, "user@netground.local");

    // Passing paths without commit_message fails cleanly BEFORE prompting approval gate.
    gate.reset();
    let err = router
        .call_tool(
            "codex",
            "netground_commit_and_push",
            json!({ "repo_id": env.repo_a_id, "paths": ["README.md"] }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, McpError::Protocol(_)));
    assert_eq!(gate.count(), 0);

    // Tamper with mcp_audit.log: WriteGuarded and Draft MUST fail closed before gate/commit/transport.
    let audit_path = env.audit.path().to_path_buf();
    let mut raw = std::fs::read(&audit_path).unwrap();
    let last = raw.len() - 1;
    raw[last] ^= 0x01;
    std::fs::write(&audit_path, &raw).unwrap();

    std::fs::write(env.repo_a_dir.join("NEW.txt"), "must not commit\n").unwrap();
    gate.reset();
    env.transport.reset_calls();
    let err = router
        .call_tool(
            "codex",
            "netground_commit_and_push",
            json!({ "repo_id": env.repo_a_id, "commit_message": "blocked by audit" }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, McpError::AuditIntegrityFailed(_)));
    assert_eq!(gate.count(), 0);
    assert_eq!(env.transport.call_count(), 0);

    let err = router
        .call_tool(
            "codex",
            "netground_draft_commit",
            json!({ "repo_id": env.repo_a_id, "message": "blocked draft" }),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, McpError::AuditIntegrityFailed(_)));
    let status = inspect_repo_status(&env.repo_a_dir).unwrap();
    assert_eq!(status.untracked, vec!["NEW.txt".to_owned()]);
}

#[tokio::test]
async fn router_truncates_oversized_unknown_tool_and_resource_audit_fields() {
    let env = setup_env(false).await;
    let router = McpRouter::new(
        env.transport.clone(),
        env.vault.clone(),
        &env.state_dir,
        env.policy.clone(),
        env.audit.clone(),
        Arc::new(DenyAllGate),
    );

    let big_tool = "x".repeat(1_536 * 1024);
    let err = router
        .call_tool("codex", &big_tool, json!({}))
        .await
        .unwrap_err();
    assert!(
        matches!(err, McpError::AccessDenied(_)),
        "expected AccessDenied for oversized tool, got {err:?}"
    );
    let entries = env.audit.read_all().unwrap();
    let tool_entry = entries.last().unwrap();
    assert_eq!(tool_entry.decision, AuditDecision::BlockedByPolicy);
    assert!(tool_entry.action.chars().count() <= 201);
    assert!(tool_entry.detail.chars().count() <= 201);

    let big_uri = format!("netground://unknown/{}", "y".repeat(1_536 * 1024));
    let err = router.read_resource("codex", &big_uri).await.unwrap_err();
    assert!(
        matches!(err, McpError::AccessDenied(_)),
        "expected AccessDenied for oversized URI, got {err:?}"
    );
    let entries = env.audit.read_all().unwrap();
    assert_eq!(entries.len(), 2);
    let res_entry = entries.last().unwrap();
    assert_eq!(res_entry.decision, AuditDecision::BlockedByPolicy);
    assert!(res_entry.action.chars().count() <= 201);
    assert!(res_entry.detail.chars().count() <= 201);
}

#[tokio::test]
async fn router_records_committed_oid_when_push_fails_after_local_commit() {
    let env = setup_env(false).await;
    env.policy
        .grant_repo("codex", env.repo_a_id, AgentTier::WriteGuarded)
        .unwrap();

    let gate = Arc::new(CountingGate::new(true));
    let router = McpRouter::new(
        env.transport.clone(),
        env.vault.clone(),
        &env.state_dir,
        env.policy.clone(),
        env.audit.clone(),
        gate.clone(),
    );

    env.transport.set_fail_next_manifest_push(true);
    let err = router
        .call_tool(
            "codex",
            "netground_commit_and_push",
            json!({
                "repo_id": env.repo_a_id,
                "commit_message": "local before fail"
            }),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, McpError::Core(_)),
        "expected Core push error, got {err:?}"
    );
    assert_eq!(gate.count(), 1);

    let repo = gix::open(&env.repo_a_dir).unwrap();
    let head_oid = repo.head_commit().unwrap().id.to_hex().to_string();
    let entries = env.audit.read_all().unwrap();
    let last = entries.last().unwrap();
    assert_eq!(last.decision, AuditDecision::Failed);
    let expected_prefix = format!("local commit {head_oid} created before push failure:");
    assert!(
        last.detail.contains(&expected_prefix),
        "expected audit detail {:?} to contain {:?}",
        last.detail,
        expected_prefix
    );
}

#[tokio::test]
async fn router_rejects_hand_edited_admin_policy_through_call_tool() {
    let env = setup_env(false).await;
    let policy_json = format!(
        r#"{{ "version": 1, "agents": [{{ "agent_id": "codex", "grants": [{{ "repo_id": "{}", "tier": "admin" }}] }}] }}"#,
        env.repo_a_id
    );
    std::fs::write(env.policy.path(), policy_json).unwrap();

    let router = McpRouter::new(
        env.transport.clone(),
        env.vault.clone(),
        &env.state_dir,
        env.policy.clone(),
        env.audit.clone(),
        Arc::new(DenyAllGate),
    );

    for (tool, args) in [
        ("netground_repo_status", json!({ "repo_id": env.repo_a_id })),
        ("netground_repo_list", json!({})),
    ] {
        let before = env.audit.read_all().unwrap().len();
        let err = router.call_tool("codex", tool, args).await.unwrap_err();
        assert!(
            matches!(err, McpError::InvalidPolicy(_)),
            "expected InvalidPolicy for {tool}, got {err:?}"
        );
        let entries = env.audit.read_all().unwrap();
        assert_eq!(entries.len(), before + 1);
        assert_eq!(
            entries.last().unwrap().decision,
            AuditDecision::BlockedByPolicy
        );
    }
}

struct RecordingGate {
    actions: Arc<RwLock<Vec<ApprovalAction>>>,
}

impl RecordingGate {
    fn new() -> Self {
        Self {
            actions: Arc::new(RwLock::new(Vec::new())),
        }
    }

    fn take(&self) -> Vec<ApprovalAction> {
        std::mem::take(&mut *self.actions.write().unwrap())
    }
}

#[async_trait]
impl HumanApprovalGate for RecordingGate {
    async fn request_approval(&self, action: &ApprovalAction) -> Result<bool, CoreError> {
        self.actions.write().unwrap().push(action.clone());
        Ok(true)
    }
}

#[tokio::test]
async fn router_shows_remainder_count_on_truncated_ping_and_labels_push_approval() {
    let env = setup_env(false).await;
    env.policy
        .grant_repo("codex", env.repo_a_id, AgentTier::WriteGuarded)
        .unwrap();

    let gate = Arc::new(RecordingGate::new());
    let router = McpRouter::new(
        env.transport.clone(),
        env.vault.clone(),
        &env.state_dir,
        env.policy.clone(),
        env.audit.clone(),
        gate.clone(),
    );

    // 100-char ping must report exact `… (+20 chars)` suffix in ApprovalAction::SendPing.
    let ping_100 = "a".repeat(80) + &"b".repeat(20);
    router
        .call_tool(
            "codex",
            "netground_send_ping",
            json!({ "repo_id": env.repo_a_id, "message": ping_100 }),
        )
        .await
        .unwrap();
    let actions = gate.take();
    assert_eq!(actions.len(), 1);
    match &actions[0] {
        ApprovalAction::SendPing { repo_name, preview } => {
            assert_eq!(repo_name, "alpha-secret");
            assert_eq!(preview, &format!("{}… (+20 chars)", "a".repeat(80)));
        }
        other => panic!("expected SendPing, got {other:?}"),
    }

    // Commit-only push with partial paths labels commit and path count without mislabeling ping.
    let long_commit = format!("{}EXTRA", "c".repeat(80));
    router
        .call_tool(
            "codex",
            "netground_commit_and_push",
            json!({
                "repo_id": env.repo_a_id,
                "commit_message": long_commit,
                "paths": ["README.md"]
            }),
        )
        .await
        .unwrap();
    let actions = gate.take();
    assert_eq!(actions.len(), 1);
    match &actions[0] {
        ApprovalAction::Push { message, .. } => {
            let msg = message.as_deref().expect("push summary present");
            assert_eq!(
                msg,
                format!("commit: \"{}… (+5 chars)\" | 1 path", "c".repeat(80))
            );
            assert!(!msg.contains("ping:"));
        }
        other => panic!("expected Push, got {other:?}"),
    }

    // Ping-only push labels ping clearly and bounds long ping text.
    let long_ping = format!("{}TAIL", "p".repeat(80));
    router
        .call_tool(
            "codex",
            "netground_commit_and_push",
            json!({
                "repo_id": env.repo_a_id,
                "ping_message": long_ping
            }),
        )
        .await
        .unwrap();
    let actions = gate.take();
    assert_eq!(actions.len(), 1);
    match &actions[0] {
        ApprovalAction::Push { message, .. } => {
            let msg = message.as_deref().expect("push summary present");
            assert_eq!(msg, format!("ping: \"{}… (+4 chars)\"", "p".repeat(80)));
            assert!(!msg.contains("commit:"));
        }
        other => panic!("expected Push, got {other:?}"),
    }
}

#[tokio::test]
async fn router_diff_does_not_false_positive_truncated_when_file_contains_marker_text() {
    let env = setup_env(false).await;
    env.policy
        .grant_repo("codex", env.repo_a_id, AgentTier::Read)
        .unwrap();

    std::fs::write(
        env.repo_a_dir.join("notes.txt"),
        "header\n... [diff truncated at 512 KiB]\n",
    )
    .unwrap();

    let router = McpRouter::new(
        env.transport.clone(),
        env.vault.clone(),
        &env.state_dir,
        env.policy.clone(),
        env.audit.clone(),
        Arc::new(DenyAllGate),
    );

    let res = router
        .call_tool(
            "codex",
            "netground_repo_diff",
            json!({ "repo_id": env.repo_a_id }),
        )
        .await
        .unwrap();
    assert_eq!(res["truncated"], false);
    let diff = res["diff"].as_str().expect("diff string");
    assert!(
        diff.contains("+... [diff truncated at 512 KiB]\n"),
        "unexpected diff: {diff:?}"
    );
}

#[tokio::test]
async fn moved_checkout_does_not_redirect_an_existing_grant() {
    let env = setup_env(false).await;
    env.policy
        .grant_repo("codex", env.repo_a_id, AgentTier::Read)
        .unwrap();
    let router = McpRouter::new(
        env.transport.clone(),
        env.vault.clone(),
        &env.state_dir,
        env.policy.clone(),
        env.audit.clone(),
        Arc::new(CountingGate::new(false)),
    );
    let args = json!({"repo_id":env.repo_a_id});
    router
        .call_tool("codex", "netground_repo_status", args.clone())
        .await
        .unwrap();
    std::fs::rename(&env.repo_a_dir, env.repo_a_dir.with_extension("moved")).unwrap();
    std::fs::rename(&env.repo_b_dir, &env.repo_a_dir).unwrap();
    assert!(router
        .call_tool("codex", "netground_repo_status", args)
        .await
        .is_err());
    let listed = router
        .read_resource("codex", "netground://repos")
        .await
        .unwrap();
    assert!(!listed.to_string().contains("beta-hidden"));
}
