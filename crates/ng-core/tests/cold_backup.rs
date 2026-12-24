use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use gix::objs::tree::EntryKind;
use ng_core::{
    restore_cold_backup, AllowAllGate, CoreError, DenyAllGate, MemoryVault, NetgroundClient,
};
use ng_crypto::{
    Argon2Params, CodeHistoryPolicy, CryptoError, EncryptedEnvelope, EpochBundle,
    HybridSigningKeypair, HybridVerifyingKey, RecoveryKit, RepoPolicy, Role, SocialHistoryPolicy,
};
use ng_social::{SignedSocialEvent, SocialEventKind};
use ng_sync::{SnapshotRecord, SyncError, SyncTransport};
use ng_vcs::{EncryptedBlobChunk, SignedManifest};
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
}

impl MockTransport {
    fn new(state: Arc<RwLock<MockServerState>>) -> Self {
        Self {
            state,
            calls: Arc::new(AtomicUsize::new(0)),
            authed_user: Arc::new(RwLock::new(None)),
        }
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
        let mut st = self.state.write().unwrap();
        st.identities.insert(pubkey_hash, verifying_key.clone());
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
        let mut st = self.state.write().unwrap();
        st.epochs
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
        for chunk in blobs {
            st.blobs.insert((repo_id, chunk.blob_id), chunk.clone());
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
        let mut out = Vec::new();
        for id in blob_ids {
            if let Some(chunk) = st.blobs.get(&(repo_id, *id)) {
                out.push(chunk.clone());
            }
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
        Ok(st.manifests.get(&repo_id).and_then(|v| v.last().cloned()))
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
            .map(|v| v.iter().filter(|e| e.seq > since_seq).cloned().collect())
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
        let record = SnapshotRecord {
            snapshot_id: Uuid::new_v4(),
            repo_id,
            manifest_seq,
            created_at_unix: 1_766_580_000,
            label_encrypted: label_encrypted.clone(),
        };
        let mut st = self.state.write().unwrap();
        st.snapshots
            .entry(repo_id)
            .or_default()
            .push(record.clone());
        Ok(record)
    }

    async fn list_snapshots(&self, repo_id: Uuid) -> Result<Vec<SnapshotRecord>, SyncError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let _ = self.require_auth()?;
        let st = self.state.read().unwrap();
        Ok(st.snapshots.get(&repo_id).cloned().unwrap_or_default())
    }
}

fn commit_files(
    repo_path: &Path,
    branch_ref: &str,
    files: &[(&str, &[u8])],
    message: &str,
    parent: Option<gix::ObjectId>,
) -> gix::ObjectId {
    let repo = gix::open(repo_path).expect("open git repo");
    let base_tree = match parent {
        Some(pid) => repo.find_commit(pid).unwrap().tree().unwrap(),
        None => repo.empty_tree(),
    };
    let mut editor = base_tree.edit().unwrap();
    for (path, content) in files {
        let blob_id = repo.write_blob(content).unwrap().detach();
        editor.upsert(*path, EntryKind::Blob, blob_id).unwrap();
    }
    let tree_id = editor.write().unwrap().detach();
    let sig = gix::actor::Signature {
        name: "Dev".into(),
        email: "dev@netground.invalid".into(),
        time: gix::date::Time {
            seconds: 1_766_580_000,
            offset: 0,
        },
    };
    let mut time_buf = Default::default();
    let sig_ref = sig.to_ref(&mut time_buf);
    let parents: Vec<gix::ObjectId> = parent.into_iter().collect();
    let oid = repo
        .commit_as(sig_ref, sig_ref, branch_ref, message, tree_id, parents)
        .unwrap()
        .detach();

    let workdir = repo.workdir().unwrap();
    for (path, content) in files {
        let full = workdir.join(path);
        if let Some(p) = full.parent() {
            std::fs::create_dir_all(p).unwrap();
        }
        std::fs::write(full, content).unwrap();
    }
    oid
}

fn fast_argon2() -> Argon2Params {
    Argon2Params {
        m_cost_kib: 64,
        t_cost: 1,
        p_cost: 1,
    }
}

#[tokio::test]
async fn cold_backup_rejects_corruption_and_wrong_keys_and_restores_offline_for_any_active_member()
{
    let server = Arc::new(RwLock::new(MockServerState::default()));
    let alice_state = TempDir::new().unwrap();
    let bob_state = TempDir::new().unwrap();
    let charlie_state = TempDir::new().unwrap();
    let repo_dir = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();

    let alice = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        alice_state.path(),
    );
    let bob = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        bob_state.path(),
    );
    let charlie = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        charlie_state.path(),
    );

    let (_alice_id, _alice_root) = alice.init_identity(None).await.unwrap();
    let (_bob_id, bob_root) = bob.init_identity(None).await.unwrap();
    let (_charlie_id, charlie_root) = charlie.init_identity(None).await.unwrap();

    let bob_kit =
        RecoveryKit::seal_with_params(&bob_root, "bob-passphrase", &fast_argon2()).unwrap();
    let charlie_kit =
        RecoveryKit::seal_with_params(&charlie_root, "charlie-passphrase", &fast_argon2()).unwrap();

    // 1. Create repo with Alice (Admin) and Bob (Member), commit code + send "knk güncelledim" ping.
    let info = alice
        .init_repo(repo_dir.path(), "netground-demo", RepoPolicy::default())
        .await
        .unwrap();
    let bob_invite = bob.export_member_invite_bundle().unwrap();
    let epoch = alice
        .invite_member(repo_dir.path(), &bob_invite, Role::Member)
        .await
        .unwrap();
    assert_eq!(epoch, 1);

    let _c1 = commit_files(
        repo_dir.path(),
        "refs/heads/main",
        &[("src/auth.rs", b"pub fn verify_pqc() -> bool { true }\n")],
        "auth pqc update",
        None,
    );
    let receipt = alice
        .push(repo_dir.path(), Some("knk güncelledim".into()))
        .await
        .unwrap();
    assert_eq!(receipt.repo_id, info.repo_id);
    assert_eq!(receipt.ping_seq, Some(1));

    // 2. Alice exports encrypted, PQC-signed archive to temp `repo.ngbak`.
    let backup_file = backup_dir.path().join("repo.ngbak");
    let summary = alice
        .export_cold_backup(repo_dir.path(), &backup_file)
        .await
        .unwrap();
    assert_eq!(summary.repo_id, info.repo_id);
    assert!(summary.chunk_count >= 1);
    assert_eq!(summary.social_event_count, 1);

    // Confirm zero plaintext leaks in the raw .ngbak archive.
    let raw_bytes = std::fs::read(&backup_file).unwrap();
    assert!(raw_bytes.starts_with(b"NGBAK001"));
    assert!(!raw_bytes.windows(b"knk".len()).any(|w| w == b"knk"));
    assert!(!raw_bytes
        .windows(b"verify_pqc".len())
        .any(|w| w == b"verify_pqc"));

    // 3. Bit-flip 1 byte inside `repo.ngbak` -> BackupIntegrityFailed and dest_dir untouched.
    let mut corrupted = raw_bytes.clone();
    let mid = corrupted.len() / 2;
    corrupted[mid] ^= 0x01;
    let corrupt_file = backup_dir.path().join("corrupt.ngbak");
    std::fs::write(&corrupt_file, &corrupted).unwrap();
    let dest_corrupt = backup_dir.path().join("restore-corrupt");
    let err =
        restore_cold_backup(&corrupt_file, &bob_kit, "bob-passphrase", &dest_corrupt).unwrap_err();
    assert!(
        matches!(err, CoreError::BackupIntegrityFailed(_)),
        "expected BackupIntegrityFailed, got {err:?}"
    );
    assert!(!dest_corrupt.exists());

    // 4. Wrong passphrase on valid `repo.ngbak` -> Crypto(RecoveryDecryptFailed) and dest_dir untouched.
    let dest_wrong_pw = backup_dir.path().join("restore-wrong-pw");
    let err =
        restore_cold_backup(&backup_file, &bob_kit, "wrong-pass", &dest_wrong_pw).unwrap_err();
    assert!(
        matches!(err, CoreError::Crypto(CryptoError::RecoveryDecryptFailed)),
        "expected RecoveryDecryptFailed, got {err:?}"
    );
    assert!(!dest_wrong_pw.exists());

    // 5. Outsider Charlie's Recovery Kit -> NotAuthorizedInBackup and dest_dir untouched.
    let dest_charlie = backup_dir.path().join("restore-charlie");
    let err = restore_cold_backup(
        &backup_file,
        &charlie_kit,
        "charlie-passphrase",
        &dest_charlie,
    )
    .unwrap_err();
    assert!(
        matches!(err, CoreError::NotAuthorizedInBackup),
        "expected NotAuthorizedInBackup, got {err:?}"
    );
    assert!(!dest_charlie.exists());

    // 6. Bob's valid Recovery Kit (with NO server running at all) -> full offline restore.
    drop(server);
    drop(alice);
    drop(bob);
    drop(charlie);

    let dest_ok = backup_dir.path().join("restore-ok");
    let restored = restore_cold_backup(&backup_file, &bob_kit, "bob-passphrase", &dest_ok)
        .expect("offline restore should succeed");
    assert_eq!(restored.repo_id, info.repo_id);
    assert_eq!(restored.repo_name, "netground-demo");
    assert_eq!(
        std::fs::read_to_string(dest_ok.join("src/auth.rs")).unwrap(),
        "pub fn verify_pqc() -> bool { true }\n"
    );
    assert_eq!(restored.restored_feed_items.len(), 1);
    match &restored.restored_feed_items[0].payload.kind {
        SocialEventKind::CommitPing { message, .. } => {
            assert_eq!(message, "knk güncelledim");
        }
        other => panic!("expected CommitPing, got {other:?}"),
    }
}

#[tokio::test]
async fn strict_mode_blocks_push_when_approval_gate_denies() {
    let server = Arc::new(RwLock::new(MockServerState::default()));
    let state_dir = TempDir::new().unwrap();
    let repo_dir = TempDir::new().unwrap();
    let bob_state = TempDir::new().unwrap();

    let transport = MockTransport::new(Arc::clone(&server));
    let client = NetgroundClient::new(
        transport.clone(),
        Arc::new(MemoryVault::default()),
        Arc::new(DenyAllGate),
        state_dir.path(),
    );
    let (_id, root) = client.init_identity(None).await.unwrap();

    let bob = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        bob_state.path(),
    );
    let _ = bob.init_identity(None).await.unwrap();
    let bob_invite = bob.export_member_invite_bundle().unwrap();

    let policy = RepoPolicy {
        strict_human_presence: true,
        ..RepoPolicy::default()
    };
    client
        .init_repo(repo_dir.path(), "strict-repo", policy)
        .await
        .unwrap();
    commit_files(
        repo_dir.path(),
        "refs/heads/main",
        &[("secret.txt", b"do not push without human approval")],
        "guarded commit",
        None,
    );

    transport.reset_calls();
    let err = client
        .push(repo_dir.path(), Some("blocked ping".into()))
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::ApprovalDenied));
    assert_eq!(
        transport.call_count(),
        0,
        "transport must not be touched when denied"
    );

    let err = client
        .send_ping(repo_dir.path(), "blocked note", None)
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::ApprovalDenied));
    assert_eq!(transport.call_count(), 0);

    let err = client
        .invite_member(repo_dir.path(), &bob_invite, Role::Member)
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::ApprovalDenied));
    assert_eq!(transport.call_count(), 0);

    let err = client
        .revoke_member(repo_dir.path(), bob_invite.user_public.pubkey_hash())
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::ApprovalDenied));
    assert_eq!(transport.call_count(), 0);

    let err = client
        .update_repo_policy(repo_dir.path(), RepoPolicy::default())
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::ApprovalDenied));
    assert_eq!(transport.call_count(), 0);

    // Export backup using an AllowAllGate client, then verify strict-mode restore gate blocks it.
    let backup_dir = TempDir::new().unwrap();
    let backup_file = backup_dir.path().join("strict.ngbak");
    let kit = RecoveryKit::seal_with_params(&root, "pw", &fast_argon2()).unwrap();
    let dest = backup_dir.path().join("should-not-exist");

    // Push once via a separate AllowAllGate client sharing the same mock state? We can just export
    // the empty epoch-0 repo via restore gate check after an approved backup export — use repo's
    // own vault? Actually export_cold_backup is read-only (not denied by strict gate).
    client
        .export_cold_backup(repo_dir.path(), &backup_file)
        .await
        .unwrap();
    let err = client
        .restore_cold_backup_with_gate(&backup_file, &kit, "pw", &dest)
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::ApprovalDenied));
    assert!(!dest.exists());
}

#[tokio::test]
async fn from_join_social_history_isolation_holds_across_multiple_invites() {
    let server = Arc::new(RwLock::new(MockServerState::default()));
    let a_dir = TempDir::new().unwrap();
    let b_dir = TempDir::new().unwrap();
    let c_dir = TempDir::new().unwrap();
    let repo_a = TempDir::new().unwrap();
    let repo_b = TempDir::new().unwrap();
    let repo_c = TempDir::new().unwrap();

    let alice = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        a_dir.path(),
    );
    let bob = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        b_dir.path(),
    );
    let carol = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        c_dir.path(),
    );

    alice.init_identity(None).await.unwrap();
    bob.init_identity(None).await.unwrap();
    carol.init_identity(None).await.unwrap();

    let policy = RepoPolicy {
        social_history: SocialHistoryPolicy::FromJoin,
        code_history: CodeHistoryPolicy::Full,
        strict_human_presence: false,
    };
    let info = alice
        .init_repo(repo_a.path(), "team", policy)
        .await
        .unwrap();
    alice
        .send_ping(repo_a.path(), "epoch-0-secret", None)
        .await
        .unwrap();

    let bob_inv = bob.export_member_invite_bundle().unwrap();
    alice
        .invite_member(repo_a.path(), &bob_inv, Role::Member)
        .await
        .unwrap();
    alice
        .send_ping(repo_a.path(), "epoch-1-for-bob", None)
        .await
        .unwrap();

    let carol_inv = carol.export_member_invite_bundle().unwrap();
    alice
        .invite_member(repo_a.path(), &carol_inv, Role::Member)
        .await
        .unwrap();
    alice
        .send_ping(repo_a.path(), "epoch-2-for-all", None)
        .await
        .unwrap();

    alice.fetch(repo_a.path()).await.unwrap();
    bob.clone_repo(info.repo_id, repo_b.path()).await.unwrap();
    carol.clone_repo(info.repo_id, repo_c.path()).await.unwrap();

    let msg_of = |items: Vec<ng_core::DecryptedFeedItem>| -> Vec<String> {
        items
            .into_iter()
            .map(|i| match i.payload.kind {
                SocialEventKind::ChatNote { message, .. } => message,
                SocialEventKind::CommitPing { message, .. } => message,
                SocialEventKind::ReviewComment { body, .. } => body,
            })
            .collect()
    };

    assert_eq!(
        msg_of(alice.read_feed(repo_a.path()).await.unwrap()),
        vec!["epoch-0-secret", "epoch-1-for-bob", "epoch-2-for-all"]
    );
    assert_eq!(
        msg_of(bob.read_feed(repo_b.path()).await.unwrap()),
        vec!["epoch-1-for-bob", "epoch-2-for-all"]
    );
    assert_eq!(
        msg_of(carol.read_feed(repo_c.path()).await.unwrap()),
        vec!["epoch-2-for-all"]
    );
}

#[tokio::test]
async fn fresh_baseline_rotation_pushes_fresh_pack_under_new_epoch_and_safety_number_matches() {
    let server = Arc::new(RwLock::new(MockServerState::default()));
    let a_dir = TempDir::new().unwrap();
    let b_dir = TempDir::new().unwrap();
    let repo_a = TempDir::new().unwrap();
    let repo_b = TempDir::new().unwrap();

    let alice = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        a_dir.path(),
    );
    let bob = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        b_dir.path(),
    );

    let (alice_id, _alice_root) = alice.init_identity(None).await.unwrap();
    let (bob_id, _bob_root) = bob.init_identity(None).await.unwrap();
    assert_eq!(
        alice.verify_safety_number(&bob_id.user_public).unwrap(),
        bob.verify_safety_number(&alice_id.user_public).unwrap()
    );

    let policy = RepoPolicy {
        social_history: SocialHistoryPolicy::FromJoin,
        code_history: CodeHistoryPolicy::FreshBaseline,
        strict_human_presence: false,
    };
    let info = alice
        .init_repo(repo_a.path(), "baseline-repo", policy)
        .await
        .unwrap();
    commit_files(
        repo_a.path(),
        "refs/heads/main",
        &[("app.rs", b"pub fn baseline() -> u32 { 42 }\n")],
        "epoch 0 commit",
        None,
    );
    let push0 = alice.push(repo_a.path(), None).await.unwrap();
    assert_eq!(push0.epoch, 0);

    // Inviting Bob under FreshBaseline rotates to epoch 1 and pushes a fresh baseline pack at epoch 1.
    let bob_inv = bob.export_member_invite_bundle().unwrap();
    let epoch1 = alice
        .invite_member(repo_a.path(), &bob_inv, Role::Member)
        .await
        .unwrap();
    assert_eq!(epoch1, 1);

    // Bob clones and decrypts cleanly using ONLY VCS_REK_1 (no epoch 0 key required).
    let pulled = bob.clone_repo(info.repo_id, repo_b.path()).await.unwrap();
    assert_eq!(pulled.fetch.epoch, 1);
    assert_eq!(
        std::fs::read_to_string(repo_b.path().join("app.rs")).unwrap(),
        "pub fn baseline() -> u32 { 42 }\n"
    );
    assert!(alice
        .state_root_fingerprint(repo_a.path())
        .unwrap()
        .is_some());
    assert_eq!(
        alice.state_root_fingerprint(repo_a.path()).unwrap(),
        bob.state_root_fingerprint(repo_b.path()).unwrap()
    );
}

#[tokio::test]
async fn chunk_epoch_mismatch_and_trailing_bytes_are_rejected() {
    let server = Arc::new(RwLock::new(MockServerState::default()));
    let a_dir = TempDir::new().unwrap();
    let repo_a = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();

    let alice = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        a_dir.path(),
    );
    let (_id, root) = alice.init_identity(None).await.unwrap();
    let kit = RecoveryKit::seal_with_params(&root, "pw", &fast_argon2()).unwrap();
    alice
        .init_repo(repo_a.path(), "epoch-check", RepoPolicy::default())
        .await
        .unwrap();
    commit_files(
        repo_a.path(),
        "refs/heads/main",
        &[("file.txt", b"hello")],
        "init",
        None,
    );
    alice.push(repo_a.path(), None).await.unwrap();

    let backup_file = backup_dir.path().join("valid.ngbak");
    alice
        .export_cold_backup(repo_a.path(), &backup_file)
        .await
        .unwrap();

    // Appending a trailing byte must be rejected as BackupIntegrityFailed.
    let mut with_trailing = std::fs::read(&backup_file).unwrap();
    with_trailing.push(0xAA);
    let trailing_file = backup_dir.path().join("trailing.ngbak");
    std::fs::write(&trailing_file, &with_trailing).unwrap();
    let dest = backup_dir.path().join("should-not-exist");
    let err = restore_cold_backup(&trailing_file, &kit, "pw", &dest).unwrap_err();
    assert!(matches!(err, CoreError::BackupIntegrityFailed(_)));
    assert!(!dest.exists());

    // Tampered chunk epoch on server is rejected by defense-in-depth verify_pack_chunk_epochs.
    {
        let mut st = server.write().unwrap();
        for chunk in st.blobs.values_mut() {
            chunk.epoch = 99;
        }
    }
    let bad_backup = backup_dir.path().join("bad-chunk-epoch.ngbak");
    let err = alice
        .export_cold_backup(repo_a.path(), &bad_backup)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            CoreError::Vcs(ng_vcs::VcsError::ChunkEpochMismatch {
                expected: 0,
                actual: 99
            })
        ),
        "expected ChunkEpochMismatch, got {err:?}"
    );
    assert!(!bad_backup.exists());
}
