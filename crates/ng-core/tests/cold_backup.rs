use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use gix::objs::tree::EntryKind;
use ng_core::{
    load_repo_state, restore_cold_backup, AllowAllGate, CoreError, DenyAllGate, MemoryVault,
    NetgroundClient, SecretVault,
};
use ng_crypto::{
    unwrap_epoch_keys_for_member, Argon2Params, CodeHistoryPolicy, CryptoError, DeviceIdentity,
    EncryptedEnvelope, EpochBundle, HybridSigningKeypair, HybridVerifyingKey, RecoveryKit,
    RepoPolicy, Role, SocialHistoryPolicy, UserPublicBundle,
};
use ng_social::{create_signed_event, SignedSocialEvent, SocialEventKind, SocialEventPayload};
use ng_sync::{SnapshotRecord, SyncError, SyncTransport};
use ng_vcs::{create_signed_manifest, EncryptedBlobChunk, ManifestPayload, SignedManifest};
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
    fail_next_social_push: Arc<AtomicBool>,
}

impl MockTransport {
    fn new(state: Arc<RwLock<MockServerState>>) -> Self {
        Self {
            state,
            calls: Arc::new(AtomicUsize::new(0)),
            authed_user: Arc::new(RwLock::new(None)),
            fail_next_social_push: Arc::new(AtomicBool::new(false)),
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
        if self.fail_next_social_push.swap(false, Ordering::SeqCst) {
            return Err(SyncError::Network("simulated social push failure".into()));
        }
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

    // Export backup (read-only), then verify strict-mode restore gate blocks it.
    let backup_dir = TempDir::new().unwrap();
    let backup_file = backup_dir.path().join("strict.ngbak");
    let kit = RecoveryKit::seal_with_params(&root, "pw", &fast_argon2()).unwrap();
    let dest = backup_dir.path().join("should-not-exist");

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
                SocialEventKind::ChatVisibility { .. }
                | SocialEventKind::TaskLabels { .. }
                | SocialEventKind::ChatChannels { .. }
                | SocialEventKind::InviteLifecycle { .. }
                | SocialEventKind::PrivateChannelEpoch { .. }
                | SocialEventKind::PrivateChannelMessage { .. }
                | SocialEventKind::PrivateChannelCarry { .. }
                | SocialEventKind::AttachmentMessage { .. }
                | SocialEventKind::PrivateChannelAttachment { .. }
                | SocialEventKind::ProfileAvatar { .. } => {
                    panic!("unexpected project metadata in message-only history")
                }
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

#[tokio::test]
async fn safe_pull_blocks_dirty_worktree_and_diverged_history_while_updating_remote_ref() {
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

    alice.init_identity(None).await.unwrap();
    bob.init_identity(None).await.unwrap();

    let info = alice
        .init_repo(repo_a.path(), "safe-pull", RepoPolicy::default())
        .await
        .unwrap();
    let bob_inv = bob.export_member_invite_bundle().unwrap();
    alice
        .invite_member(repo_a.path(), &bob_inv, Role::Member)
        .await
        .unwrap();

    let c1 = commit_files(
        repo_a.path(),
        "refs/heads/main",
        &[("shared.txt", b"v1"), ("old.txt", b"remove-me")],
        "c1",
        None,
    );
    alice.push(repo_a.path(), None).await.unwrap();

    bob.clone_repo(info.repo_id, repo_b.path()).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(repo_b.path().join("shared.txt")).unwrap(),
        "v1"
    );

    // Alice pushes c2 which updates shared.txt and removes old.txt (via fresh tree).
    let repo_a_git = gix::open(repo_a.path()).unwrap();
    let mut editor = repo_a_git.empty_tree().edit().unwrap();
    let v2_blob = repo_a_git.write_blob(b"v2-from-alice").unwrap().detach();
    let added_blob = repo_a_git.write_blob(b"new-from-alice").unwrap().detach();
    editor
        .upsert("shared.txt", EntryKind::Blob, v2_blob)
        .unwrap();
    editor
        .upsert("added.txt", EntryKind::Blob, added_blob)
        .unwrap();
    let tree_c2 = editor.write().unwrap().detach();
    let sig = gix::actor::Signature {
        name: "Alice".into(),
        email: "alice@netground.invalid".into(),
        time: gix::date::Time {
            seconds: 1_766_580_010,
            offset: 0,
        },
    };
    let mut tbuf = Default::default();
    let sig_ref = sig.to_ref(&mut tbuf);
    let c2 = repo_a_git
        .commit_as(sig_ref, sig_ref, "refs/heads/main", "c2", tree_c2, vec![c1])
        .unwrap()
        .detach();
    alice.push(repo_a.path(), None).await.unwrap();

    // 1. Dirty local modification blocks pull and preserves local file.
    std::fs::write(repo_b.path().join("shared.txt"), b"bob-unsaved-work").unwrap();
    let dirty_err = bob.pull(repo_b.path()).await.unwrap_err();
    assert!(
        matches!(
            dirty_err,
            CoreError::Vcs(ng_vcs::VcsError::DirtyWorktree { .. })
        ),
        "expected DirtyWorktree, got {dirty_err:?}"
    );
    assert_eq!(
        std::fs::read_to_string(repo_b.path().join("shared.txt")).unwrap(),
        "bob-unsaved-work"
    );
    assert!(!repo_b.path().join("added.txt").exists());
    // Remote tracking ref was safely updated without touching local HEAD.
    let bob_git = gix::open(repo_b.path()).unwrap();
    assert_eq!(bob_git.head_id().unwrap().detach(), c1);
    assert_eq!(
        bob_git
            .find_reference("refs/remotes/netground/main")
            .unwrap()
            .id()
            .detach(),
        c2
    );

    // 2. Clean untracked collision blocks pull and preserves untracked file.
    std::fs::write(repo_b.path().join("shared.txt"), b"v1").unwrap();
    std::fs::write(repo_b.path().join("added.txt"), b"bob-untracked").unwrap();
    let col_err = bob.pull(repo_b.path()).await.unwrap_err();
    assert!(
        matches!(
            col_err,
            CoreError::Vcs(ng_vcs::VcsError::UntrackedCollision { .. })
        ),
        "expected UntrackedCollision, got {col_err:?}"
    );
    assert_eq!(
        std::fs::read_to_string(repo_b.path().join("added.txt")).unwrap(),
        "bob-untracked"
    );
    assert_eq!(bob_git.head_id().unwrap().detach(), c1);

    // 3. Remove colliding untracked file -> clean fast-forward pull updates, adds, removes, and advances HEAD.
    std::fs::remove_file(repo_b.path().join("added.txt")).unwrap();
    let pulled = bob.pull(repo_b.path()).await.unwrap();
    assert_eq!(pulled.checked_out_commit, Some(c2.to_hex().to_string()));
    assert_eq!(
        std::fs::read_to_string(repo_b.path().join("shared.txt")).unwrap(),
        "v2-from-alice"
    );
    assert_eq!(
        std::fs::read_to_string(repo_b.path().join("added.txt")).unwrap(),
        "new-from-alice"
    );
    assert!(!repo_b.path().join("old.txt").exists());
    assert_eq!(bob_git.head_id().unwrap().detach(), c2);

    // 4. Diverged local commit blocks pull with NonFastForward, keeps local HEAD/files, updates remote tracking ref.
    let _bob_div = commit_files(
        repo_b.path(),
        "refs/heads/main",
        &[("shared.txt", b"bob-diverged")],
        "bob diverged",
        Some(c2),
    );
    let alice_div = commit_files(
        repo_a.path(),
        "refs/heads/main",
        &[("shared.txt", b"alice-diverged")],
        "alice diverged",
        Some(c2),
    );
    alice.push(repo_a.path(), None).await.unwrap();

    let nff_err = bob.pull(repo_b.path()).await.unwrap_err();
    assert!(
        matches!(
            nff_err,
            CoreError::Vcs(ng_vcs::VcsError::NonFastForward { .. })
        ),
        "expected NonFastForward, got {nff_err:?}"
    );
    assert_eq!(
        std::fs::read_to_string(repo_b.path().join("shared.txt")).unwrap(),
        "bob-diverged"
    );
    let bob_git_after = gix::open(repo_b.path()).unwrap();
    assert_ne!(bob_git_after.head_id().unwrap().detach(), alice_div);
    assert_eq!(
        bob_git_after
            .find_reference("refs/remotes/netground/main")
            .unwrap()
            .id()
            .detach(),
        alice_div
    );
}

#[tokio::test]
async fn export_cold_backup_verifies_chunk_aead_and_does_not_desync_local_pin() {
    let server = Arc::new(RwLock::new(MockServerState::default()));
    let a_dir = TempDir::new().unwrap();
    let b_dir = TempDir::new().unwrap();
    let repo_a = TempDir::new().unwrap();
    let repo_b = TempDir::new().unwrap();
    let backup_dir = TempDir::new().unwrap();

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
    alice.init_identity(None).await.unwrap();
    bob.init_identity(None).await.unwrap();

    let info = alice
        .init_repo(repo_a.path(), "backup-sync", RepoPolicy::default())
        .await
        .unwrap();
    let bob_inv = bob.export_member_invite_bundle().unwrap();
    alice
        .invite_member(repo_a.path(), &bob_inv, Role::Member)
        .await
        .unwrap();

    let c1 = commit_files(
        repo_a.path(),
        "refs/heads/main",
        &[("v.txt", b"v1")],
        "commit 1",
        None,
    );
    alice.push(repo_a.path(), None).await.unwrap();

    // Bob clones commit 1.
    bob.clone_repo(info.repo_id, repo_b.path()).await.unwrap();
    assert_eq!(bob.repo_info(repo_b.path()).unwrap().manifest_seq, 1);

    // Alice pushes commit 2 while Bob remains at commit 1.
    commit_files(
        repo_a.path(),
        "refs/heads/main",
        &[("v.txt", b"v2")],
        "commit 2",
        Some(c1),
    );
    alice.push(repo_a.path(), None).await.unwrap();

    // Flip 1 byte in a server blob's ciphertext (keeping blob_id and epoch identical).
    let (saved_key, saved_chunk) = {
        let mut st = server.write().unwrap();
        let (&key, chunk) = st.blobs.iter().next().unwrap();
        let orig = chunk.clone();
        st.blobs.get_mut(&key).unwrap().envelope.ciphertext[0] ^= 0x55;
        (key, orig)
    };
    let bad_file = backup_dir.path().join("bad-aead.ngbak");
    let err = bob
        .export_cold_backup(repo_b.path(), &bad_file)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err,
            CoreError::Vcs(ng_vcs::VcsError::Crypto(CryptoError::AuthenticationFailed))
        ),
        "expected AuthenticationFailed, got {err:?}"
    );
    assert!(!bad_file.exists());

    // Restore server blob; Bob exports cold backup while still behind commit 2.
    server.write().unwrap().blobs.insert(saved_key, saved_chunk);
    let ok_file = backup_dir.path().join("ok.ngbak");
    bob.export_cold_backup(repo_b.path(), &ok_file)
        .await
        .unwrap();
    assert!(ok_file.exists());

    // Bob's local pin MUST remain at manifest_seq 1 (export is strictly non-mutating).
    assert_eq!(bob.repo_info(repo_b.path()).unwrap().manifest_seq, 1);

    // Subsequent fetch + pull must still import commit 2 cleanly.
    bob.pull(repo_b.path()).await.unwrap();
    assert_eq!(bob.repo_info(repo_b.path()).unwrap().manifest_seq, 2);
    assert_eq!(
        std::fs::read_to_string(repo_b.path().join("v.txt")).unwrap(),
        "v2"
    );
}

#[tokio::test]
async fn readonly_member_cannot_forge_manifest_or_social_event() {
    let server = Arc::new(RwLock::new(MockServerState::default()));
    let a_dir = TempDir::new().unwrap();
    let c_dir = TempDir::new().unwrap();
    let repo_a = TempDir::new().unwrap();

    let carol_vault = Arc::new(MemoryVault::default());
    let alice = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        a_dir.path(),
    );
    let carol = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::clone(&carol_vault) as Arc<dyn SecretVault>,
        Arc::new(AllowAllGate),
        c_dir.path(),
    );
    alice.init_identity(None).await.unwrap();
    let (carol_id, _carol_root) = carol.init_identity(None).await.unwrap();

    let info = alice
        .init_repo(repo_a.path(), "ro-repo", RepoPolicy::default())
        .await
        .unwrap();
    let carol_inv = carol.export_member_invite_bundle().unwrap();
    alice
        .invite_member(repo_a.path(), &carol_inv, Role::ReadOnly)
        .await
        .unwrap();

    let carol_dev = carol_vault.load_device_identity().unwrap().unwrap();
    let e1 = server.read().unwrap().epochs[&info.repo_id][1].clone();
    let (vcs1, soc1, _, _) = unwrap_epoch_keys_for_member(&e1, &carol_dev.kem).unwrap();

    // Inject ReadOnly-signed manifest directly on server.
    let forged_m = create_signed_manifest(
        info.repo_id,
        &vcs1,
        1,
        None,
        &ManifestPayload {
            repo_name: "evil".into(),
            refs: Default::default(),
            pack_manifest: Vec::new(),
        },
        &carol_dev.signing,
        carol_id.pubkey_hash,
    )
    .unwrap();
    server
        .write()
        .unwrap()
        .manifests
        .entry(info.repo_id)
        .or_default()
        .push(forged_m);
    let err = alice.fetch(repo_a.path()).await.unwrap_err();
    assert!(
        matches!(err, CoreError::Crypto(CryptoError::InvalidTransition(_))),
        "expected InvalidTransition for ReadOnly manifest, got {err:?}"
    );
    server.write().unwrap().manifests.remove(&info.repo_id);

    // Inject ReadOnly-signed social event directly on server.
    let forged_s = create_signed_event(
        info.repo_id,
        &soc1,
        1,
        None,
        &SocialEventPayload {
            author_display_hint: "carol".into(),
            created_at_unix: 1_766_580_000,
            kind: SocialEventKind::ChatNote {
                message: "forged".into(),
                mentions: Vec::new(),
            },
        },
        &carol_dev.signing,
        carol_id.pubkey_hash,
    )
    .unwrap();
    server
        .write()
        .unwrap()
        .social
        .entry(info.repo_id)
        .or_default()
        .push(forged_s);
    let err = alice.fetch(repo_a.path()).await.unwrap_err();
    assert!(
        matches!(err, CoreError::Crypto(CryptoError::InvalidTransition(_))),
        "expected InvalidTransition for ReadOnly social event, got {err:?}"
    );
}

#[tokio::test]
async fn social_event_epoch_rollback_is_rejected() {
    let server = Arc::new(RwLock::new(MockServerState::default()));
    let a_dir = TempDir::new().unwrap();
    let b_dir = TempDir::new().unwrap();
    let repo_a = TempDir::new().unwrap();
    let repo_b = TempDir::new().unwrap();

    let alice_vault = Arc::new(MemoryVault::default());
    let alice = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::clone(&alice_vault) as Arc<dyn SecretVault>,
        Arc::new(AllowAllGate),
        a_dir.path(),
    );
    let bob = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        b_dir.path(),
    );
    let (alice_id, alice_root) = alice.init_identity(None).await.unwrap();
    bob.init_identity(None).await.unwrap();

    let info = alice
        .init_repo(repo_a.path(), "mono-repo", RepoPolicy::default())
        .await
        .unwrap();
    alice
        .send_ping(repo_a.path(), "epoch 0 ping", None)
        .await
        .unwrap();
    let bob_inv = bob.export_member_invite_bundle().unwrap();
    alice
        .invite_member(repo_a.path(), &bob_inv, Role::Member)
        .await
        .unwrap();
    alice
        .send_ping(repo_a.path(), "epoch 1 ping", None)
        .await
        .unwrap();

    // Clone clean state for Bob at seq 2 (epoch 1).
    bob.clone_repo(info.repo_id, repo_b.path()).await.unwrap();

    // Inject seq 3 claiming older epoch 0 (chained properly from seq 2's event hash).
    let alice_dev = alice_vault.load_device_identity().unwrap().unwrap();
    let e0 = server.read().unwrap().epochs[&info.repo_id][0].clone();
    let (_, soc0, _, _) = unwrap_epoch_keys_for_member(&e0, &alice_dev.kem).unwrap();
    let prev_hash = server.read().unwrap().social[&info.repo_id]
        .last()
        .unwrap()
        .event_hash();
    let downgraded = create_signed_event(
        info.repo_id,
        &soc0,
        3,
        Some(prev_hash),
        &SocialEventPayload {
            author_display_hint: "alice".into(),
            created_at_unix: 1_766_580_100,
            kind: SocialEventKind::ChatNote {
                message: "downgraded epoch".into(),
                mentions: Vec::new(),
            },
        },
        &alice_dev.signing,
        alice_id.pubkey_hash,
    )
    .unwrap();
    server
        .write()
        .unwrap()
        .social
        .get_mut(&info.repo_id)
        .unwrap()
        .push(downgraded.clone());

    let err = bob.fetch(repo_b.path()).await.unwrap_err();
    assert!(
        matches!(err, CoreError::Sync(SyncError::RollbackDetected { .. })),
        "expected RollbackDetected, got {err:?}"
    );

    // Also verify read_feed rejects tampered local cache with epoch rollback.
    let mut bad_state = load_repo_state(repo_b.path()).unwrap();
    bad_state.social_events.push(downgraded.clone());
    ng_core::save_repo_state(repo_b.path(), &bad_state).unwrap();
    let err = bob.read_feed(repo_b.path()).await.unwrap_err();
    assert!(
        matches!(err, CoreError::Sync(SyncError::RollbackDetected { .. })),
        "expected RollbackDetected in read_feed, got {err:?}"
    );

    // And verify restore_cold_backup rejects a signed .ngbak carrying a social epoch rollback.
    let backup_dir = TempDir::new().unwrap();
    let kit = RecoveryKit::seal_with_params(&alice_root, "pw", &fast_argon2()).unwrap();
    let epochs = server.read().unwrap().epochs[&info.repo_id].clone();
    let social_events = server.read().unwrap().social[&info.repo_id].clone();
    let signable = ng_core::ColdBackupArchive {
        repo_id: info.repo_id,
        epochs: epochs.clone(),
        latest_manifest: None,
        social_events: social_events.clone(),
        chunks: Vec::new(),
        exporter_pubkey_hash: alice_id.pubkey_hash,
        archive_signature: alice_dev.signing.sign(ng_core::COLD_BACKUP_SIG_DOMAIN, b""),
    };
    #[derive(serde::Serialize)]
    struct Signable<'a> {
        repo_id: Uuid,
        epochs: &'a [EpochBundle],
        latest_manifest: &'a Option<SignedManifest>,
        social_events: &'a [SignedSocialEvent],
        chunks: &'a [EncryptedBlobChunk],
        exporter_pubkey_hash: [u8; 32],
    }
    let signable_bytes = postcard::to_stdvec(&Signable {
        repo_id: info.repo_id,
        epochs: &epochs,
        latest_manifest: &None,
        social_events: &social_events,
        chunks: &[],
        exporter_pubkey_hash: alice_id.pubkey_hash,
    })
    .unwrap();
    let mut archive = signable;
    archive.archive_signature = alice_dev
        .signing
        .sign(ng_core::COLD_BACKUP_SIG_DOMAIN, &signable_bytes);
    let mut raw = ng_core::COLD_BACKUP_MAGIC.to_vec();
    raw.extend_from_slice(&postcard::to_stdvec(&archive).unwrap());
    let bad_bak = backup_dir.path().join("rollback.ngbak");
    std::fs::write(&bad_bak, &raw).unwrap();
    let dest = backup_dir.path().join("should-not-exist");
    let err = restore_cold_backup(&bad_bak, &kit, "pw", &dest).unwrap_err();
    assert!(
        matches!(err, CoreError::BackupIntegrityFailed(_)),
        "expected BackupIntegrityFailed, got {err:?}"
    );
    assert!(!dest.exists());
}

#[tokio::test]
async fn push_persists_manifest_even_when_ping_fails() {
    let server = Arc::new(RwLock::new(MockServerState::default()));
    let a_dir = TempDir::new().unwrap();
    let repo_a = TempDir::new().unwrap();

    let transport = MockTransport::new(Arc::clone(&server));
    let client = NetgroundClient::new(
        transport.clone(),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        a_dir.path(),
    );
    client.init_identity(None).await.unwrap();
    client
        .init_repo(repo_a.path(), "persist-test", RepoPolicy::default())
        .await
        .unwrap();
    commit_files(
        repo_a.path(),
        "refs/heads/main",
        &[("a.txt", b"hello")],
        "c1",
        None,
    );

    transport
        .fail_next_social_push
        .store(true, Ordering::SeqCst);
    let err = client
        .push(repo_a.path(), Some("ping will fail".into()))
        .await
        .unwrap_err();
    assert!(matches!(err, CoreError::Sync(SyncError::Network(_))));

    let info = client.repo_info(repo_a.path()).unwrap();
    assert_eq!(info.manifest_seq, 1, "manifest must already be persisted");
    assert_eq!(info.social_seq, 0);
}

#[tokio::test]
async fn clone_populates_known_oids_local_branch_and_head_and_guards_empty_refs() {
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

    let info = alice
        .init_repo(repo_a.path(), "clone-push", RepoPolicy::default())
        .await
        .unwrap();
    let bob_inv = bob.export_member_invite_bundle().unwrap();
    let carol_inv = carol.export_member_invite_bundle().unwrap();
    alice
        .invite_member(repo_a.path(), &bob_inv, Role::Member)
        .await
        .unwrap();
    alice
        .invite_member(repo_a.path(), &carol_inv, Role::Member)
        .await
        .unwrap();

    let c1 = commit_files(
        repo_a.path(),
        "refs/heads/main",
        &[("file1.txt", b"first")],
        "c1",
        None,
    );
    alice.push(repo_a.path(), None).await.unwrap();

    // Bob clones and verifies HEAD, refs/heads/main, and populated known_oids.
    bob.clone_repo(info.repo_id, repo_b.path()).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(repo_b.path().join(".git/HEAD"))
            .unwrap()
            .trim(),
        "ref: refs/heads/main"
    );
    let bob_state = load_repo_state(repo_b.path()).unwrap();
    assert!(bob_state.known_oids.contains(&c1.to_hex().to_string()));

    // Bob commits on top of cloned main and pushes only delta objects.
    let c2 = commit_files(
        repo_b.path(),
        "refs/heads/main",
        &[("file2.txt", b"second")],
        "c2",
        Some(c1),
    );
    let bob_push = bob.push(repo_b.path(), None).await.unwrap();
    assert_eq!(bob_push.manifest_seq, 2);
    let bob_state_after = load_repo_state(repo_b.path()).unwrap();
    assert!(bob_state_after
        .known_oids
        .contains(&c2.to_hex().to_string()));

    // Carol clones, deletes local refs/heads/main, and attempts push -> MUST refuse wiping refs.
    carol.clone_repo(info.repo_id, repo_c.path()).await.unwrap();
    std::fs::remove_file(repo_c.path().join(".git/refs/heads/main")).unwrap();
    let err = carol.push(repo_c.path(), None).await.unwrap_err();
    assert!(
        matches!(err, CoreError::InvalidArgument(_)),
        "expected empty-refs guard error, got {err:?}"
    );
}

#[tokio::test]
async fn fresh_baseline_emits_new_epoch_manifest_on_rollover_and_persists_epoch() {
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
    alice.init_identity(None).await.unwrap();
    bob.init_identity(None).await.unwrap();

    // Case 1: Empty repo with manifest at epoch 0 -> rotate to FreshBaseline emits epoch-1 manifest.
    let info = alice
        .init_repo(repo_a.path(), "empty-baseline", RepoPolicy::default())
        .await
        .unwrap();
    alice.push(repo_a.path(), None).await.unwrap();
    assert_eq!(
        load_repo_state(repo_a.path())
            .unwrap()
            .latest_manifest
            .unwrap()
            .epoch,
        0
    );

    let fresh_policy = RepoPolicy {
        code_history: CodeHistoryPolicy::FreshBaseline,
        social_history: SocialHistoryPolicy::FromJoin,
        strict_human_presence: false,
    };
    let e1 = alice
        .update_repo_policy(repo_a.path(), fresh_policy)
        .await
        .unwrap();
    assert_eq!(e1, 1);
    let state_after = load_repo_state(repo_a.path()).unwrap();
    assert_eq!(state_after.current_epoch().unwrap().epoch, 1);
    assert_eq!(state_after.latest_manifest.unwrap().epoch, 1);

    // Case 2: Simulate stale epoch-0 manifest under FreshBaseline epoch 1, then push -> re-exports under epoch 1.
    let repo2_dir = TempDir::new().unwrap();
    let info2 = alice
        .init_repo(repo2_dir.path(), "rollover-push", RepoPolicy::default())
        .await
        .unwrap();
    commit_files(
        repo2_dir.path(),
        "refs/heads/main",
        &[("x.rs", b"pub fn x() {}\n")],
        "c1",
        None,
    );
    alice.push(repo2_dir.path(), None).await.unwrap();
    let bob_inv = bob.export_member_invite_bundle().unwrap();
    // Save epoch-0 manifest before rotating to FreshBaseline so we can simulate interrupted baseline push.
    let m0 = server.read().unwrap().manifests[&info2.repo_id][0].clone();
    let mut pre_rollover = load_repo_state(repo2_dir.path()).unwrap();
    alice
        .update_repo_policy(repo2_dir.path(), fresh_policy)
        .await
        .unwrap();
    alice
        .invite_member(repo2_dir.path(), &bob_inv, Role::Member)
        .await
        .unwrap();
    // Restore local manifest pointer to stale epoch-0 manifest matching pre-rollover state.
    pre_rollover.epochs = load_repo_state(repo2_dir.path()).unwrap().epochs;
    pre_rollover.latest_manifest = Some(m0.clone());
    pre_rollover.pin.manifest_epoch = m0.epoch;
    pre_rollover.pin.manifest_seq = m0.seq;
    pre_rollover.pin.manifest_hash = m0.state_hash();
    ng_core::save_repo_state(repo2_dir.path(), &pre_rollover).unwrap();
    {
        let mut st = server.write().unwrap();
        st.manifests.insert(info2.repo_id, vec![m0]);
    }
    let receipt = alice.push(repo2_dir.path(), None).await.unwrap();
    assert_eq!(receipt.epoch, 2);
    bob.clone_repo(info2.repo_id, repo_b.path()).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(repo_b.path().join("x.rs")).unwrap(),
        "pub fn x() {}\n"
    );
    let _ = info;
}

#[derive(Default)]
struct MinimalFourMethodVault {
    dev: RwLock<Option<DeviceIdentity>>,
    root_pub: RwLock<Option<UserPublicBundle>>,
}

impl SecretVault for MinimalFourMethodVault {
    fn store_device_identity(&self, identity: &DeviceIdentity) -> Result<(), CoreError> {
        *self.dev.write().unwrap() = Some(identity.clone());
        Ok(())
    }

    fn load_device_identity(&self) -> Result<Option<DeviceIdentity>, CoreError> {
        Ok(self.dev.read().unwrap().clone())
    }

    fn store_root_public(&self, bundle: &UserPublicBundle) -> Result<(), CoreError> {
        *self.root_pub.write().unwrap() = Some(bundle.clone());
        Ok(())
    }

    fn load_root_public(&self) -> Result<Option<UserPublicBundle>, CoreError> {
        Ok(self.root_pub.read().unwrap().clone())
    }
}

#[tokio::test]
async fn minimal_four_method_vault_works_with_init_identity_and_with_root_helpers() {
    let server = Arc::new(RwLock::new(MockServerState::default()));
    let state_dir = TempDir::new().unwrap();
    let repo_dir = TempDir::new().unwrap();

    let client = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MinimalFourMethodVault::default()),
        Arc::new(AllowAllGate),
        state_dir.path(),
    );
    let (_id, root) = client.init_identity(None).await.unwrap();
    let kit = client
        .export_recovery_kit_with_root(&root, "strong-pass")
        .unwrap();
    assert!(!kit.is_empty());
    let info = client
        .init_repo_with_root(
            repo_dir.path(),
            "min-vault-repo",
            RepoPolicy::default(),
            &root,
        )
        .await
        .unwrap();
    assert_eq!(info.epoch, 0);
}

#[tokio::test]
async fn load_repo_state_rejects_tampered_epochs_in_repo_bin() {
    let server = Arc::new(RwLock::new(MockServerState::default()));
    let state_dir = TempDir::new().unwrap();
    let repo_dir = TempDir::new().unwrap();
    let client = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        state_dir.path(),
    );
    let _ = client.init_identity(None).await.unwrap();
    let _info = client
        .init_repo(repo_dir.path(), "tamper-test", RepoPolicy::default())
        .await
        .unwrap();

    // Valid repo.bin loads cleanly.
    let valid = load_repo_state(repo_dir.path()).unwrap();
    assert_eq!(valid.epochs.len(), 1);

    // Tampered policy in persisted epoch bundle must fail signature verification on load.
    let mut tampered_policy = valid.clone();
    tampered_policy.epochs[0].policy.strict_human_presence = true;
    ng_core::save_repo_state(repo_dir.path(), &tampered_policy).unwrap();
    assert!(matches!(
        load_repo_state(repo_dir.path()).unwrap_err(),
        CoreError::Crypto(CryptoError::InvalidSignature)
    ));

    // Mismatched repo_id on persisted epoch bundle must be rejected.
    let mut wrong_repo = valid.clone();
    wrong_repo.repo_id = Uuid::new_v4();
    ng_core::save_repo_state(repo_dir.path(), &wrong_repo).unwrap();
    assert!(matches!(
        load_repo_state(repo_dir.path()).unwrap_err(),
        CoreError::Crypto(CryptoError::InvalidTransition(_))
    ));

    // Empty epochs vector must be rejected.
    let mut empty_epochs = valid;
    empty_epochs.epochs.clear();
    ng_core::save_repo_state(repo_dir.path(), &empty_epochs).unwrap();
    assert!(matches!(
        load_repo_state(repo_dir.path()).unwrap_err(),
        CoreError::Store(_)
    ));
}

#[tokio::test]
async fn update_repo_policy_patch_syncs_remote_before_applying_and_preserves_strict_mode() {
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
    let bob_vault = Arc::new(MemoryVault::default());
    let bob_allow = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::clone(&bob_vault) as Arc<dyn SecretVault>,
        Arc::new(AllowAllGate),
        b_dir.path(),
    );
    let bob_deny = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::clone(&bob_vault) as Arc<dyn SecretVault>,
        Arc::new(DenyAllGate),
        b_dir.path(),
    );
    alice.init_identity(None).await.unwrap();
    bob_allow.init_identity(None).await.unwrap();

    let info = alice
        .init_repo(repo_a.path(), "policy-patch", RepoPolicy::default())
        .await
        .unwrap();
    let bob_inv = bob_allow.export_member_invite_bundle().unwrap();
    alice
        .invite_member(repo_a.path(), &bob_inv, Role::Admin)
        .await
        .unwrap();
    bob_allow
        .clone_repo(info.repo_id, repo_b.path())
        .await
        .unwrap();
    assert!(
        !load_repo_state(repo_b.path())
            .unwrap()
            .current_policy()
            .unwrap()
            .strict_human_presence
    );

    // Alice remotely turns strict_human_presence ON while Bob's local cache is still stale (false).
    alice
        .update_repo_policy(
            repo_a.path(),
            RepoPolicy {
                strict_human_presence: true,
                ..RepoPolicy::default()
            },
        )
        .await
        .unwrap();

    let patch = ng_core::RepoPolicyPatch {
        social_history: Some(SocialHistoryPolicy::Full),
        code_history: None,
        strict_human_presence: None,
    };

    // With DenyAllGate, syncing the remote strict policy MUST block the patch update.
    bob_deny.authenticate().await.unwrap();
    let err = bob_deny
        .update_repo_policy_patch(repo_b.path(), patch)
        .await
        .unwrap_err();
    assert!(
        matches!(err, CoreError::ApprovalDenied),
        "expected ApprovalDenied, got {err:?}"
    );

    let (epoch, applied) = bob_allow
        .update_repo_policy_patch(repo_b.path(), patch)
        .await
        .unwrap();
    assert_eq!(epoch, 3);
    assert_eq!(applied.social_history, SocialHistoryPolicy::Full);
    assert!(
        applied.strict_human_presence,
        "stale local cache must not disable remotely enabled strict_human_presence"
    );
    assert!(
        load_repo_state(repo_b.path())
            .unwrap()
            .current_policy()
            .unwrap()
            .strict_human_presence
    );
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn assert_no_leaks(label: &str, bytes: &[u8], forbidden_needles: &[Vec<u8>]) {
    for needle in forbidden_needles {
        assert!(
            !contains_bytes(bytes, needle),
            "{label} leaked forbidden bytes ({} bytes, preview {:?})",
            needle.len(),
            String::from_utf8_lossy(needle)
        );
    }
}

fn scan_git_objects_for_leaks(repo_path: &Path, forbidden_needles: &[Vec<u8>]) {
    let repo = gix::open(repo_path).expect("open cloned repo");
    let iter = repo.objects.iter().expect("iter git objects");
    for oid_res in iter {
        let oid = oid_res.expect("read object id");
        let obj = repo.find_object(oid).expect("find object");
        assert_no_leaks(
            &format!("object {}", oid.to_hex()),
            &obj.data,
            forbidden_needles,
        );
        let oid_hex = oid.to_hex().to_string();
        assert_no_leaks(
            &format!("object id hex {oid_hex}"),
            oid_hex.as_bytes(),
            forbidden_needles,
        );
        assert_no_leaks(
            &format!("object id raw {oid_hex}"),
            oid.as_bytes(),
            forbidden_needles,
        );
    }

    let objects_dir = repo_path.join(".git").join("objects");
    if objects_dir.is_dir() {
        let mut stack = vec![objects_dir];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    let raw = std::fs::read(&path).unwrap();
                    assert_no_leaks(
                        &format!("raw object file {}", path.display()),
                        &raw,
                        forbidden_needles,
                    );
                }
            }
        }
    }
}

fn decrypt_server_packs_for_bob(
    server: &Arc<RwLock<MockServerState>>,
    repo_id: Uuid,
    bob_vault: &Arc<MemoryVault>,
) -> (Vec<Vec<u8>>, ng_vcs::ManifestPayload) {
    let bob_dev = bob_vault.load_device_identity().unwrap().unwrap();
    let st = server.read().unwrap();
    let epochs = &st.epochs[&repo_id];
    let latest_epoch = epochs.last().unwrap();
    let (vcs_key, _soc_key, vcs_hist, _soc_hist) =
        unwrap_epoch_keys_for_member(latest_epoch, &bob_dev.kem).unwrap();
    assert!(
        vcs_hist.is_empty(),
        "FreshBaseline member must not receive prior VCS epoch keys"
    );
    let mut vcs_keys = HashMap::new();
    vcs_keys.insert(vcs_key.epoch, vcs_key);
    let manifest = st.manifests[&repo_id].last().unwrap().clone();
    let author_epoch = epochs.iter().find(|e| e.epoch == manifest.epoch).unwrap();
    let member = author_epoch
        .members
        .iter()
        .find(|m| m.user_pubkey_hash == manifest.author_pubkey_hash)
        .unwrap();
    let payload =
        ng_vcs::verify_and_decrypt_manifest(&manifest, &vcs_keys, &member.devices[0].signing_vk)
            .unwrap();
    let mut chunk_map = HashMap::new();
    for ((rid, bid), chunk) in &st.blobs {
        if *rid == repo_id {
            chunk_map.insert(*bid, chunk.clone());
        }
    }
    let mut packs = Vec::new();
    for pack in &payload.pack_manifest {
        packs.push(
            ng_vcs::decrypt_and_join_pack(repo_id, &vcs_keys, &pack.chunk_ids, &chunk_map).unwrap(),
        );
    }
    (packs, payload)
}

#[tokio::test]
async fn fresh_baseline_hides_prior_git_history() {
    let server = Arc::new(RwLock::new(MockServerState::default()));
    let a_dir = TempDir::new().unwrap();
    let b_dir = TempDir::new().unwrap();
    let repo_a = TempDir::new().unwrap();
    let repo_b = TempDir::new().unwrap();
    let repo_b2 = TempDir::new().unwrap();

    let bob_vault = Arc::new(MemoryVault::default());
    let alice = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        a_dir.path(),
    );
    let bob = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::clone(&bob_vault) as Arc<dyn SecretVault>,
        Arc::new(AllowAllGate),
        b_dir.path(),
    );
    alice.init_identity(None).await.unwrap();
    bob.init_identity(None).await.unwrap();

    let info = alice
        .init_repo(repo_a.path(), "secret-history-repo", RepoPolicy::default())
        .await
        .unwrap();

    // Commit 1: secret file + secret commit message + custom author.
    let secret_payload = b"TOP_SECRET_PRE_BASELINE_PAYLOAD";
    let c1 = {
        let repo = gix::open(repo_a.path()).unwrap();
        let mut editor = repo.empty_tree().edit().unwrap();
        let secret_blob = repo.write_blob(secret_payload).unwrap().detach();
        let app_blob = repo
            .write_blob(b"pub fn v() -> u32 { 1 }\n")
            .unwrap()
            .detach();
        editor
            .upsert("secret.txt", EntryKind::Blob, secret_blob)
            .unwrap();
        editor.upsert("app.rs", EntryKind::Blob, app_blob).unwrap();
        let tree_id = editor.write().unwrap().detach();
        let sig = gix::actor::Signature {
            name: "Alice Secret".into(),
            email: "alice.secret@corp.invalid".into(),
            time: gix::date::Time {
                seconds: 1_766_580_000,
                offset: 0,
            },
        };
        let mut tbuf = Default::default();
        let sig_ref = sig.to_ref(&mut tbuf);
        let oid = repo
            .commit_as(
                sig_ref,
                sig_ref,
                "refs/heads/main",
                "SECRET_MSG_V1 add top secret",
                tree_id,
                std::iter::empty::<gix::ObjectId>(),
            )
            .unwrap()
            .detach();
        std::fs::write(repo_a.path().join("secret.txt"), secret_payload).unwrap();
        std::fs::write(repo_a.path().join("app.rs"), b"pub fn v() -> u32 { 1 }\n").unwrap();
        // Also attach a tag and legacy branch pointing at commit 1.
        repo.edit_references_as(
            [
                gix::refs::transaction::RefEdit::update(
                    gix::refs::FullName::try_from("refs/tags/v0-secret").unwrap(),
                    oid,
                    gix::refs::transaction::PreviousValue::Any,
                    "tag secret commit",
                ),
                gix::refs::transaction::RefEdit::update(
                    gix::refs::FullName::try_from("refs/heads/legacy").unwrap(),
                    oid,
                    gix::refs::transaction::PreviousValue::Any,
                    "legacy branch",
                ),
            ],
            Some(sig_ref),
        )
        .unwrap();
        oid
    };

    // Commit 2: edit app.rs (secret.txt still present).
    let c2 = commit_files(
        repo_a.path(),
        "refs/heads/main",
        &[("app.rs", b"pub fn v() -> u32 { 2 }\n")],
        "SECRET_MSG_V2 update app",
        Some(c1),
    );

    // Commit 3: delete secret.txt (fresh tree containing only app.rs).
    let c3 = {
        let repo = gix::open(repo_a.path()).unwrap();
        let mut editor = repo.empty_tree().edit().unwrap();
        let app_blob = repo
            .write_blob(b"pub fn v() -> u32 { 2 }\n")
            .unwrap()
            .detach();
        editor.upsert("app.rs", EntryKind::Blob, app_blob).unwrap();
        let tree_id = editor.write().unwrap().detach();
        let sig = gix::actor::Signature {
            name: "Alice Secret".into(),
            email: "alice.secret@corp.invalid".into(),
            time: gix::date::Time {
                seconds: 1_766_580_020,
                offset: 0,
            },
        };
        let mut tbuf = Default::default();
        let sig_ref = sig.to_ref(&mut tbuf);
        let oid = repo
            .commit_as(
                sig_ref,
                sig_ref,
                "refs/heads/main",
                "SECRET_MSG_V3 delete secret",
                tree_id,
                [c2],
            )
            .unwrap()
            .detach();
        std::fs::remove_file(repo_a.path().join("secret.txt")).unwrap();
        std::fs::write(repo_a.path().join("app.rs"), b"pub fn v() -> u32 { 2 }\n").unwrap();
        oid
    };

    // Point HEAD explicitly at refs/heads/main.
    std::fs::write(repo_a.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    alice.push(repo_a.path(), None).await.unwrap();

    // Switch to FreshBaseline and invite Bob (rotates to epoch 1, then epoch 2).
    let fresh_policy = RepoPolicy {
        code_history: CodeHistoryPolicy::FreshBaseline,
        social_history: SocialHistoryPolicy::FromJoin,
        strict_human_presence: false,
    };
    let e1 = alice
        .update_repo_policy(repo_a.path(), fresh_policy)
        .await
        .unwrap();
    assert_eq!(e1, 1);
    let bob_inv = bob.export_member_invite_bundle().unwrap();
    let e2 = alice
        .invite_member(repo_a.path(), &bob_inv, Role::Member)
        .await
        .unwrap();
    assert_eq!(e2, 2);

    let forbidden: Vec<Vec<u8>> = vec![
        secret_payload.to_vec(),
        b"SECRET_MSG_V1".to_vec(),
        b"SECRET_MSG_V2".to_vec(),
        b"SECRET_MSG_V3".to_vec(),
        b"alice.secret@corp.invalid".to_vec(),
        c1.to_hex().to_string().into_bytes(),
        c2.to_hex().to_string().into_bytes(),
        c3.to_hex().to_string().into_bytes(),
        c1.as_bytes().to_vec(),
        c2.as_bytes().to_vec(),
        c3.as_bytes().to_vec(),
    ];

    // Bob clones the repo.
    let pulled = bob.clone_repo(info.repo_id, repo_b.path()).await.unwrap();
    assert_eq!(pulled.fetch.epoch, 2);
    assert_eq!(
        std::fs::read_to_string(repo_b.path().join("app.rs")).unwrap(),
        "pub fn v() -> u32 { 2 }\n"
    );
    assert!(!repo_b.path().join("secret.txt").exists());

    // Bob's commit history must contain exactly 1 parentless orphan commit with neutral metadata.
    let bob_history = ng_vcs::list_commit_history(repo_b.path(), None, 50).unwrap();
    assert_eq!(
        bob_history.len(),
        1,
        "expected exactly 1 orphan commit, got {bob_history:?}"
    );
    assert!(bob_history[0].parents.is_empty());
    assert_eq!(bob_history[0].author_name, "Netground Baseline");
    assert_eq!(bob_history[0].author_email, "baseline@netground.local");
    assert_eq!(bob_history[0].message_summary, "Fresh baseline snapshot");

    // No old tags or branches in Bob's repo.
    let bob_git = gix::open(repo_b.path()).unwrap();
    assert!(bob_git
        .try_find_reference("refs/tags/v0-secret")
        .unwrap()
        .is_none());
    assert!(bob_git
        .try_find_reference("refs/heads/legacy")
        .unwrap()
        .is_none());
    assert!(bob_git
        .try_find_reference("refs/remotes/netground/legacy")
        .unwrap()
        .is_none());

    // Zero occurrences of secret payload, commit messages, author, or old OIDs in packs & .git/objects.
    let (packs, payload) = decrypt_server_packs_for_bob(&server, info.repo_id, &bob_vault);
    assert_eq!(payload.refs.len(), 1);
    assert!(payload.refs.contains_key("refs/heads/main"));
    for (idx, pack) in packs.iter().enumerate() {
        assert_no_leaks(&format!("decrypted pack {idx}"), pack, &forbidden);
    }
    scan_git_objects_for_leaks(repo_b.path(), &forbidden);

    // Alice's own local Git repo must remain completely unmutated (3 commits + tag + legacy branch).
    let alice_history = ng_vcs::list_commit_history(repo_a.path(), None, 50).unwrap();
    assert_eq!(alice_history.len(), 3);
    assert_eq!(alice_history[0].oid, c3.to_hex().to_string());
    let alice_git = gix::open(repo_a.path()).unwrap();
    assert!(alice_git
        .try_find_reference("refs/tags/v0-secret")
        .unwrap()
        .is_some());
    assert!(alice_git
        .try_find_reference("refs/heads/legacy")
        .unwrap()
        .is_some());

    // Subsequent Alice fetch + no-op push must NOT leak old history back into epoch 2.
    let seq_before = alice.repo_info(repo_a.path()).unwrap().manifest_seq;
    alice.fetch(repo_a.path()).await.unwrap();
    let noop_receipt = alice.push(repo_a.path(), None).await.unwrap();
    assert_eq!(noop_receipt.manifest_seq, seq_before);
    let (packs_after_noop, _) = decrypt_server_packs_for_bob(&server, info.repo_id, &bob_vault);
    for (idx, pack) in packs_after_noop.iter().enumerate() {
        assert_no_leaks(&format!("post-noop pack {idx}"), pack, &forbidden);
    }

    // Subsequent Alice commit c4 on top of full local history + push must refuse NonFastForward
    // instead of silently overwriting O1 (and must NOT leak c1/c2/c3 into epoch 2).
    let _c4 = commit_files(
        repo_a.path(),
        "refs/heads/main",
        &[("app.rs", b"pub fn v() -> u32 { 3 }\n")],
        "SECRET_MSG_V4 post baseline edit",
        Some(c3),
    );
    let err = alice.push(repo_a.path(), None).await.unwrap_err();
    assert!(
        matches!(err, CoreError::Vcs(ng_vcs::VcsError::NonFastForward { .. })),
        "expected NonFastForward, got {err:?}"
    );
    let (packs_after_c4, _) = decrypt_server_packs_for_bob(&server, info.repo_id, &bob_vault);
    for (idx, pack) in packs_after_c4.iter().enumerate() {
        assert_no_leaks(&format!("post-c4 pack {idx}"), pack, &forbidden);
    }
    bob.clone_repo(info.repo_id, repo_b2.path()).await.unwrap();
    assert_eq!(
        std::fs::read_to_string(repo_b2.path().join("app.rs")).unwrap(),
        "pub fn v() -> u32 { 2 }\n"
    );
    assert!(!repo_b2.path().join("secret.txt").exists());
    let bob2_history = ng_vcs::list_commit_history(repo_b2.path(), None, 50).unwrap();
    assert_eq!(bob2_history.len(), 1);
    assert!(bob2_history[0].parents.is_empty());
    scan_git_objects_for_leaks(repo_b2.path(), &forbidden);
}

#[tokio::test]
async fn fresh_baseline_refuses_admin_overwrite_of_member_commit() {
    let server = Arc::new(RwLock::new(MockServerState::default()));
    let a_dir = TempDir::new().unwrap();
    let b_dir = TempDir::new().unwrap();
    let c_dir = TempDir::new().unwrap();
    let repo_a = TempDir::new().unwrap();
    let repo_b = TempDir::new().unwrap();
    let repo_c = TempDir::new().unwrap();

    let bob_vault = Arc::new(MemoryVault::default());
    let alice = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        a_dir.path(),
    );
    let bob = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::clone(&bob_vault) as Arc<dyn SecretVault>,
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

    let fresh_policy = RepoPolicy {
        code_history: CodeHistoryPolicy::FreshBaseline,
        social_history: SocialHistoryPolicy::FromJoin,
        strict_human_presence: false,
    };
    let info = alice
        .init_repo(repo_a.path(), "no-clobber", RepoPolicy::default())
        .await
        .unwrap();

    let c1 = commit_files(
        repo_a.path(),
        "refs/heads/main",
        &[
            ("secret.txt", b"TOP_SECRET_NO_CLOBBER"),
            ("app.rs", b"pub fn a() -> u32 { 1 }\n"),
        ],
        "add secret",
        None,
    );
    let c2 = {
        let repo = gix::open(repo_a.path()).unwrap();
        let mut editor = repo.empty_tree().edit().unwrap();
        let app_blob = repo
            .write_blob(b"pub fn a() -> u32 { 2 }\n")
            .unwrap()
            .detach();
        editor.upsert("app.rs", EntryKind::Blob, app_blob).unwrap();
        let tree_id = editor.write().unwrap().detach();
        let sig = gix::actor::Signature {
            name: "Alice".into(),
            email: "alice@netground.invalid".into(),
            time: gix::date::Time {
                seconds: 1_766_580_010,
                offset: 0,
            },
        };
        let mut tbuf = Default::default();
        let sig_ref = sig.to_ref(&mut tbuf);
        let oid = repo
            .commit_as(
                sig_ref,
                sig_ref,
                "refs/heads/main",
                "delete secret",
                tree_id,
                [c1],
            )
            .unwrap()
            .detach();
        std::fs::remove_file(repo_a.path().join("secret.txt")).unwrap();
        std::fs::write(repo_a.path().join("app.rs"), b"pub fn a() -> u32 { 2 }\n").unwrap();
        oid
    };
    std::fs::write(repo_a.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    alice.push(repo_a.path(), None).await.unwrap();

    alice
        .update_repo_policy(repo_a.path(), fresh_policy)
        .await
        .unwrap();
    let bob_inv = bob.export_member_invite_bundle().unwrap();
    let carol_inv = carol.export_member_invite_bundle().unwrap();
    alice
        .invite_member(repo_a.path(), &bob_inv, Role::Member)
        .await
        .unwrap();
    alice
        .invite_member(repo_a.path(), &carol_inv, Role::Member)
        .await
        .unwrap();

    // Bob clones O1, commits B1 on top of O1, and pushes B1 cleanly.
    let pulled = bob.clone_repo(info.repo_id, repo_b.path()).await.unwrap();
    let o1_oid = gix::ObjectId::from_hex(pulled.checked_out_commit.unwrap().as_bytes()).unwrap();
    let b1 = commit_files(
        repo_b.path(),
        "refs/heads/main",
        &[("bob.rs", b"pub fn bob() -> bool { true }\n")],
        "bob feature",
        Some(o1_oid),
    );
    let bob_push = bob.push(repo_b.path(), None).await.unwrap();
    let seq_with_b1 = bob_push.manifest_seq;

    // Alice fetches B1 (still on local full-history c2, no new commits) and tries to push -> NonFastForward.
    alice.fetch(repo_a.path()).await.unwrap();
    let err = alice.push(repo_a.path(), None).await.unwrap_err();
    assert!(
        matches!(err, CoreError::Vcs(ng_vcs::VcsError::NonFastForward { .. })),
        "expected NonFastForward when Alice has no new commits behind B1, got {err:?}"
    );
    assert_eq!(
        server.read().unwrap().manifests[&info.repo_id]
            .last()
            .unwrap()
            .seq,
        seq_with_b1
    );

    // Alice commits c3 on top of c2 and tries to push -> still NonFastForward; B1 untouched.
    let c3 = commit_files(
        repo_a.path(),
        "refs/heads/main",
        &[("alice.rs", b"pub fn alice() {}\n")],
        "alice divergent commit",
        Some(c2),
    );
    let err2 = alice.push(repo_a.path(), None).await.unwrap_err();
    assert!(
        matches!(
            err2,
            CoreError::Vcs(ng_vcs::VcsError::NonFastForward { .. })
        ),
        "expected NonFastForward when Alice diverges from B1, got {err2:?}"
    );
    assert_eq!(
        server.read().unwrap().manifests[&info.repo_id]
            .last()
            .unwrap()
            .seq,
        seq_with_b1
    );

    // Carol clones and sees Bob's B1 intact (app.rs + bob.rs, no alice.rs, no secret history).
    let carol_pulled = carol.clone_repo(info.repo_id, repo_c.path()).await.unwrap();
    assert_eq!(
        carol_pulled.checked_out_commit,
        Some(b1.to_hex().to_string())
    );
    assert_eq!(
        std::fs::read_to_string(repo_c.path().join("app.rs")).unwrap(),
        "pub fn a() -> u32 { 2 }\n"
    );
    assert_eq!(
        std::fs::read_to_string(repo_c.path().join("bob.rs")).unwrap(),
        "pub fn bob() -> bool { true }\n"
    );
    assert!(!repo_c.path().join("alice.rs").exists());

    let forbidden = vec![
        b"TOP_SECRET_NO_CLOBBER".to_vec(),
        c1.to_hex().to_string().into_bytes(),
        c2.to_hex().to_string().into_bytes(),
        c3.to_hex().to_string().into_bytes(),
        c1.as_bytes().to_vec(),
        c2.as_bytes().to_vec(),
        c3.as_bytes().to_vec(),
    ];
    let (packs, _) = decrypt_server_packs_for_bob(&server, info.repo_id, &bob_vault);
    for (idx, pack) in packs.iter().enumerate() {
        assert_no_leaks(&format!("pack {idx}"), pack, &forbidden);
    }
    scan_git_objects_for_leaks(repo_c.path(), &forbidden);
}

#[tokio::test]
async fn fresh_baseline_empty_remote_refs_still_exports_orphan() {
    let server = Arc::new(RwLock::new(MockServerState::default()));
    let a_dir = TempDir::new().unwrap();
    let b_dir = TempDir::new().unwrap();
    let bob_vault = Arc::new(MemoryVault::default());
    let alice = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        a_dir.path(),
    );
    let bob = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::clone(&bob_vault) as Arc<dyn SecretVault>,
        Arc::new(AllowAllGate),
        b_dir.path(),
    );
    alice.init_identity(None).await.unwrap();
    bob.init_identity(None).await.unwrap();
    let bob_inv = bob.export_member_invite_bundle().unwrap();

    let fresh_policy = RepoPolicy {
        code_history: CodeHistoryPolicy::FreshBaseline,
        social_history: SocialHistoryPolicy::FromJoin,
        strict_human_presence: false,
    };

    // Subcase A: unborn repo rotated to FreshBaseline (manifest has refs: {}), then 3 commits + push.
    let repo_a = TempDir::new().unwrap();
    let repo_b = TempDir::new().unwrap();
    let info_a = alice
        .init_repo(repo_a.path(), "empty-refs-baseline", RepoPolicy::default())
        .await
        .unwrap();
    alice.push(repo_a.path(), None).await.unwrap();
    alice
        .update_repo_policy(repo_a.path(), fresh_policy)
        .await
        .unwrap();
    alice
        .invite_member(repo_a.path(), &bob_inv, Role::Member)
        .await
        .unwrap();

    let secret_a = b"TOP_SECRET_EMPTY_START";
    let c1 = commit_files(
        repo_a.path(),
        "refs/heads/main",
        &[("secret.txt", secret_a), ("main.rs", b"fn main() {}\n")],
        "SECRET_EMPTY_1",
        None,
    );
    let c2 = commit_files(
        repo_a.path(),
        "refs/heads/main",
        &[("main.rs", b"fn main() { println!(\"ok\"); }\n")],
        "SECRET_EMPTY_2",
        Some(c1),
    );
    let c3 = {
        let repo = gix::open(repo_a.path()).unwrap();
        let mut editor = repo.empty_tree().edit().unwrap();
        let main_blob = repo
            .write_blob(b"fn main() { println!(\"ok\"); }\n")
            .unwrap()
            .detach();
        editor
            .upsert("main.rs", EntryKind::Blob, main_blob)
            .unwrap();
        let tree_id = editor.write().unwrap().detach();
        let sig = gix::actor::Signature {
            name: "Alice".into(),
            email: "alice@local".into(),
            time: gix::date::Time {
                seconds: 1_766_580_020,
                offset: 0,
            },
        };
        let mut tbuf = Default::default();
        let sig_ref = sig.to_ref(&mut tbuf);
        let oid = repo
            .commit_as(
                sig_ref,
                sig_ref,
                "refs/heads/main",
                "SECRET_EMPTY_3",
                tree_id,
                [c2],
            )
            .unwrap()
            .detach();
        std::fs::remove_file(repo_a.path().join("secret.txt")).unwrap();
        oid
    };
    std::fs::write(repo_a.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    alice.push(repo_a.path(), None).await.unwrap();

    let forbidden_a = vec![
        secret_a.to_vec(),
        b"SECRET_EMPTY_1".to_vec(),
        b"SECRET_EMPTY_2".to_vec(),
        b"SECRET_EMPTY_3".to_vec(),
        c1.to_hex().to_string().into_bytes(),
        c2.to_hex().to_string().into_bytes(),
        c3.to_hex().to_string().into_bytes(),
        c1.as_bytes().to_vec(),
        c2.as_bytes().to_vec(),
        c3.as_bytes().to_vec(),
    ];
    bob.clone_repo(info_a.repo_id, repo_b.path()).await.unwrap();
    let hist_a = ng_vcs::list_commit_history(repo_b.path(), None, 10).unwrap();
    assert_eq!(hist_a.len(), 1);
    assert!(hist_a[0].parents.is_empty());
    assert_eq!(hist_a[0].author_name, "Netground Baseline");
    assert!(!repo_b.path().join("secret.txt").exists());
    let (packs_a, _) = decrypt_server_packs_for_bob(&server, info_a.repo_id, &bob_vault);
    for (idx, pack) in packs_a.iter().enumerate() {
        assert_no_leaks(&format!("subcase-a pack {idx}"), pack, &forbidden_a);
    }
    scan_git_objects_for_leaks(repo_b.path(), &forbidden_a);

    // Subcase B: brand-new FreshBaseline repo (prev_refs == None) with 3 local commits before initial push.
    let repo_a2 = TempDir::new().unwrap();
    let repo_b2 = TempDir::new().unwrap();
    let info_b = alice
        .init_repo(repo_a2.path(), "initial-push-baseline", fresh_policy)
        .await
        .unwrap();
    alice
        .invite_member(repo_a2.path(), &bob_inv, Role::Member)
        .await
        .unwrap();
    let secret_b = b"TOP_SECRET_NO_PRIOR_MANIFEST";
    let d1 = commit_files(
        repo_a2.path(),
        "refs/heads/main",
        &[("secret.txt", secret_b), ("lib.rs", b"pub fn x() {}\n")],
        "SECRET_INIT_1",
        None,
    );
    let d2 = {
        let repo = gix::open(repo_a2.path()).unwrap();
        let mut editor = repo.empty_tree().edit().unwrap();
        let lib_blob = repo.write_blob(b"pub fn x() {}\n").unwrap().detach();
        editor.upsert("lib.rs", EntryKind::Blob, lib_blob).unwrap();
        let tree_id = editor.write().unwrap().detach();
        let sig = gix::actor::Signature {
            name: "Alice".into(),
            email: "alice@local".into(),
            time: gix::date::Time {
                seconds: 1_766_580_030,
                offset: 0,
            },
        };
        let mut tbuf = Default::default();
        let sig_ref = sig.to_ref(&mut tbuf);
        let oid = repo
            .commit_as(
                sig_ref,
                sig_ref,
                "refs/heads/main",
                "SECRET_INIT_2",
                tree_id,
                [d1],
            )
            .unwrap()
            .detach();
        std::fs::remove_file(repo_a2.path().join("secret.txt")).unwrap();
        oid
    };
    std::fs::write(repo_a2.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    alice.push(repo_a2.path(), None).await.unwrap();

    let forbidden_b = vec![
        secret_b.to_vec(),
        b"SECRET_INIT_1".to_vec(),
        b"SECRET_INIT_2".to_vec(),
        d1.to_hex().to_string().into_bytes(),
        d2.to_hex().to_string().into_bytes(),
        d1.as_bytes().to_vec(),
        d2.as_bytes().to_vec(),
    ];
    bob.clone_repo(info_b.repo_id, repo_b2.path())
        .await
        .unwrap();
    let hist_b = ng_vcs::list_commit_history(repo_b2.path(), None, 10).unwrap();
    assert_eq!(hist_b.len(), 1);
    assert!(hist_b[0].parents.is_empty());
    assert_eq!(hist_b[0].author_name, "Netground Baseline");
    assert!(!repo_b2.path().join("secret.txt").exists());
    let (packs_b, _) = decrypt_server_packs_for_bob(&server, info_b.repo_id, &bob_vault);
    for (idx, pack) in packs_b.iter().enumerate() {
        assert_no_leaks(&format!("subcase-b pack {idx}"), pack, &forbidden_b);
    }
    scan_git_objects_for_leaks(repo_b2.path(), &forbidden_b);
}

#[tokio::test]
async fn fresh_baseline_epoch_rotation_refuses_clobbering_member_commit() {
    let server = Arc::new(RwLock::new(MockServerState::default()));
    let a_dir = TempDir::new().unwrap();
    let b_dir = TempDir::new().unwrap();
    let c_dir = TempDir::new().unwrap();
    let repo_a = TempDir::new().unwrap();
    let repo_b = TempDir::new().unwrap();
    let repo_b2 = TempDir::new().unwrap();

    let alice_vault = Arc::new(MemoryVault::default());
    let bob_vault = Arc::new(MemoryVault::default());
    let alice = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::clone(&alice_vault) as Arc<dyn SecretVault>,
        Arc::new(AllowAllGate),
        a_dir.path(),
    );
    let bob = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::clone(&bob_vault) as Arc<dyn SecretVault>,
        Arc::new(AllowAllGate),
        b_dir.path(),
    );
    let carol = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        c_dir.path(),
    );
    let (_alice_id, alice_root) = alice.init_identity(None).await.unwrap();
    bob.init_identity(None).await.unwrap();
    carol.init_identity(None).await.unwrap();
    let bob_inv = bob.export_member_invite_bundle().unwrap();
    let carol_inv = carol.export_member_invite_bundle().unwrap();

    let fresh_policy = RepoPolicy {
        code_history: CodeHistoryPolicy::FreshBaseline,
        social_history: SocialHistoryPolicy::FromJoin,
        strict_human_presence: false,
    };
    let info = alice
        .init_repo(repo_a.path(), "no-clobber-rotation", RepoPolicy::default())
        .await
        .unwrap();

    let c1 = commit_files(
        repo_a.path(),
        "refs/heads/main",
        &[
            ("secret.txt", b"TOP_SECRET_ROTATION_GUARD"),
            ("app.rs", b"pub fn a() -> u32 { 1 }\n"),
        ],
        "add secret",
        None,
    );
    let c2 = {
        let repo = gix::open(repo_a.path()).unwrap();
        let mut editor = repo.empty_tree().edit().unwrap();
        let app_blob = repo
            .write_blob(b"pub fn a() -> u32 { 2 }\n")
            .unwrap()
            .detach();
        editor.upsert("app.rs", EntryKind::Blob, app_blob).unwrap();
        let tree_id = editor.write().unwrap().detach();
        let sig = gix::actor::Signature {
            name: "Alice".into(),
            email: "alice@netground.invalid".into(),
            time: gix::date::Time {
                seconds: 1_766_580_010,
                offset: 0,
            },
        };
        let mut tbuf = Default::default();
        let sig_ref = sig.to_ref(&mut tbuf);
        let oid = repo
            .commit_as(
                sig_ref,
                sig_ref,
                "refs/heads/main",
                "delete secret",
                tree_id,
                [c1],
            )
            .unwrap()
            .detach();
        std::fs::remove_file(repo_a.path().join("secret.txt")).unwrap();
        std::fs::write(repo_a.path().join("app.rs"), b"pub fn a() -> u32 { 2 }\n").unwrap();
        oid
    };
    std::fs::write(repo_a.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    alice.push(repo_a.path(), None).await.unwrap();

    alice
        .update_repo_policy(repo_a.path(), fresh_policy)
        .await
        .unwrap();
    alice
        .invite_member(repo_a.path(), &bob_inv, Role::Member)
        .await
        .unwrap();

    // Bob clones O1, commits B1 on top of O1, and pushes B1.
    let pulled = bob.clone_repo(info.repo_id, repo_b.path()).await.unwrap();
    let o1_oid = gix::ObjectId::from_hex(pulled.checked_out_commit.unwrap().as_bytes()).unwrap();
    let b1 = commit_files(
        repo_b.path(),
        "refs/heads/main",
        &[("bob.rs", b"pub fn bob() -> bool { true }\n")],
        "bob feature 1",
        Some(o1_oid),
    );
    let bob_push = bob.push(repo_b.path(), None).await.unwrap();
    let epoch_before = bob_push.epoch;
    let seq_before = bob_push.manifest_seq;

    // Alice fetches (gets manifest with B1 while remaining on stale local c2).
    alice.fetch(repo_a.path()).await.unwrap();

    // invite_member, revoke_member, and update_repo_policy must all refuse BEFORE advancing epoch.
    let err_invite = alice
        .invite_member(repo_a.path(), &carol_inv, Role::Member)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err_invite,
            CoreError::Vcs(ng_vcs::VcsError::NonFastForward { .. })
        ),
        "expected NonFastForward on invite_member, got {err_invite:?}"
    );
    let err_revoke = alice
        .revoke_member(repo_a.path(), bob_inv.pubkey_hash())
        .await
        .unwrap_err();
    assert!(
        matches!(
            err_revoke,
            CoreError::Vcs(ng_vcs::VcsError::NonFastForward { .. })
        ),
        "expected NonFastForward on revoke_member, got {err_revoke:?}"
    );
    let err_policy = alice
        .update_repo_policy(
            repo_a.path(),
            RepoPolicy {
                social_history: SocialHistoryPolicy::Full,
                ..fresh_policy
            },
        )
        .await
        .unwrap_err();
    assert!(
        matches!(
            err_policy,
            CoreError::Vcs(ng_vcs::VcsError::NonFastForward { .. })
        ),
        "expected NonFastForward on update_repo_policy, got {err_policy:?}"
    );

    {
        let st = server.read().unwrap();
        assert_eq!(st.epochs[&info.repo_id].last().unwrap().epoch, epoch_before);
        assert_eq!(st.manifests[&info.repo_id].last().unwrap().seq, seq_before);
    }

    // Even when Alice has NOT fetched Bob's newer commit B2, invite_member fetches latest manifest
    // and refuses BEFORE pushing a new epoch.
    let b2 = commit_files(
        repo_b.path(),
        "refs/heads/main",
        &[("bob2.rs", b"pub fn bob2() -> u32 { 2 }\n")],
        "bob feature 2",
        Some(b1),
    );
    let seq_with_b2 = bob.push(repo_b.path(), None).await.unwrap().manifest_seq;
    let err_unfetched = alice
        .invite_member(repo_a.path(), &carol_inv, Role::Member)
        .await
        .unwrap_err();
    assert!(
        matches!(
            err_unfetched,
            CoreError::Vcs(ng_vcs::VcsError::NonFastForward { .. })
        ),
        "expected NonFastForward on unfetched B2 before invite_member, got {err_unfetched:?}"
    );
    {
        let st = server.read().unwrap();
        assert_eq!(st.epochs[&info.repo_id].last().unwrap().epoch, epoch_before);
        assert_eq!(st.manifests[&info.repo_id].last().unwrap().seq, seq_with_b2);
    }

    // Simulate an external epoch rotation after B2 so Alice hits the fresh_baseline_rollover
    // branch in push_inner while still on stale local c2.
    {
        let alice_dev = alice_vault.load_device_identity().unwrap().unwrap();
        let mut st = server.write().unwrap();
        let prev_epoch = st.epochs[&info.repo_id].last().unwrap().clone();
        let (_vcs_key, soc_key, _vcs_hist, _soc_hist) =
            unwrap_epoch_keys_for_member(&prev_epoch, &alice_dev.kem).unwrap();
        let members = prev_epoch.members.clone();
        let grant_social: Vec<[u8; 32]> = members.iter().map(|m| m.user_pubkey_hash).collect();
        let (next_epoch, _, _) = ng_crypto::rotate_epoch(
            &prev_epoch,
            &[],
            &[soc_key],
            members,
            fresh_policy,
            &alice_dev.signing,
            alice_root.pubkey_hash(),
            &grant_social,
        )
        .unwrap();
        st.epochs.get_mut(&info.repo_id).unwrap().push(next_epoch);
    }
    alice.fetch(repo_a.path()).await.unwrap();
    let err_rollover = alice.push(repo_a.path(), None).await.unwrap_err();
    assert!(
        matches!(
            err_rollover,
            CoreError::Vcs(ng_vcs::VcsError::NonFastForward { .. })
        ),
        "expected NonFastForward on fresh_baseline_rollover, got {err_rollover:?}"
    );
    assert_eq!(
        server.read().unwrap().manifests[&info.repo_id]
            .last()
            .unwrap()
            .seq,
        seq_with_b2
    );

    // Bob's B2 remains intact on the server and free of pre-baseline secrets.
    let pulled_b2 = bob.clone_repo(info.repo_id, repo_b2.path()).await.unwrap();
    assert_eq!(pulled_b2.checked_out_commit, Some(b2.to_hex().to_string()));
    assert_eq!(
        std::fs::read_to_string(repo_b2.path().join("bob.rs")).unwrap(),
        "pub fn bob() -> bool { true }\n"
    );
    assert_eq!(
        std::fs::read_to_string(repo_b2.path().join("bob2.rs")).unwrap(),
        "pub fn bob2() -> u32 { 2 }\n"
    );
    let forbidden = vec![
        b"TOP_SECRET_ROTATION_GUARD".to_vec(),
        c1.to_hex().to_string().into_bytes(),
        c2.to_hex().to_string().into_bytes(),
        c1.as_bytes().to_vec(),
        c2.as_bytes().to_vec(),
    ];
    scan_git_objects_for_leaks(repo_b2.path(), &forbidden);
}

#[tokio::test]
async fn fresh_baseline_post_reset_push_does_not_leak_legacy_branch_or_tag() {
    let server = Arc::new(RwLock::new(MockServerState::default()));
    let a_dir = TempDir::new().unwrap();
    let b_dir = TempDir::new().unwrap();
    let repo_a = TempDir::new().unwrap();
    let repo_b = TempDir::new().unwrap();
    let repo_b_fresh = TempDir::new().unwrap();

    let bob_vault = Arc::new(MemoryVault::default());
    let alice = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        a_dir.path(),
    );
    let bob = NetgroundClient::new(
        MockTransport::new(Arc::clone(&server)),
        Arc::clone(&bob_vault) as Arc<dyn SecretVault>,
        Arc::new(AllowAllGate),
        b_dir.path(),
    );
    alice.init_identity(None).await.unwrap();
    bob.init_identity(None).await.unwrap();
    let bob_inv = bob.export_member_invite_bundle().unwrap();

    let info = alice
        .init_repo(repo_a.path(), "no-legacy-leak", RepoPolicy::default())
        .await
        .unwrap();

    let secret_payload = b"TOP_SECRET_PRE_BASELINE_PAYLOAD";
    let c1 = {
        let repo = gix::open(repo_a.path()).unwrap();
        let mut editor = repo.empty_tree().edit().unwrap();
        let secret_blob = repo.write_blob(secret_payload).unwrap().detach();
        let app_blob = repo
            .write_blob(b"pub fn v() -> u32 { 1 }\n")
            .unwrap()
            .detach();
        editor
            .upsert("secret.txt", EntryKind::Blob, secret_blob)
            .unwrap();
        editor.upsert("app.rs", EntryKind::Blob, app_blob).unwrap();
        let tree_id = editor.write().unwrap().detach();
        let sig = gix::actor::Signature {
            name: "Alice Secret".into(),
            email: "alice.secret@corp.invalid".into(),
            time: gix::date::Time {
                seconds: 1_766_580_000,
                offset: 0,
            },
        };
        let mut tbuf = Default::default();
        let sig_ref = sig.to_ref(&mut tbuf);
        let oid = repo
            .commit_as(
                sig_ref,
                sig_ref,
                "refs/heads/main",
                "SECRET_MSG_V1 add top secret",
                tree_id,
                std::iter::empty::<gix::ObjectId>(),
            )
            .unwrap()
            .detach();
        std::fs::write(repo_a.path().join("secret.txt"), secret_payload).unwrap();
        std::fs::write(repo_a.path().join("app.rs"), b"pub fn v() -> u32 { 1 }\n").unwrap();
        repo.edit_references_as(
            [
                gix::refs::transaction::RefEdit::update(
                    gix::refs::FullName::try_from("refs/tags/v0-secret").unwrap(),
                    oid,
                    gix::refs::transaction::PreviousValue::Any,
                    "tag secret commit",
                ),
                gix::refs::transaction::RefEdit::update(
                    gix::refs::FullName::try_from("refs/heads/legacy").unwrap(),
                    oid,
                    gix::refs::transaction::PreviousValue::Any,
                    "legacy branch",
                ),
            ],
            Some(sig_ref),
        )
        .unwrap();
        oid
    };

    let c2 = {
        let repo = gix::open(repo_a.path()).unwrap();
        let mut editor = repo.empty_tree().edit().unwrap();
        let app_blob = repo
            .write_blob(b"pub fn v() -> u32 { 2 }\n")
            .unwrap()
            .detach();
        editor.upsert("app.rs", EntryKind::Blob, app_blob).unwrap();
        let tree_id = editor.write().unwrap().detach();
        let sig = gix::actor::Signature {
            name: "Alice Secret".into(),
            email: "alice.secret@corp.invalid".into(),
            time: gix::date::Time {
                seconds: 1_766_580_010,
                offset: 0,
            },
        };
        let mut tbuf = Default::default();
        let sig_ref = sig.to_ref(&mut tbuf);
        let oid = repo
            .commit_as(
                sig_ref,
                sig_ref,
                "refs/heads/main",
                "SECRET_MSG_V2 delete secret",
                tree_id,
                [c1],
            )
            .unwrap()
            .detach();
        std::fs::remove_file(repo_a.path().join("secret.txt")).unwrap();
        std::fs::write(repo_a.path().join("app.rs"), b"pub fn v() -> u32 { 2 }\n").unwrap();
        oid
    };

    std::fs::write(repo_a.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    alice.push(repo_a.path(), None).await.unwrap();

    let fresh_policy = RepoPolicy {
        code_history: CodeHistoryPolicy::FreshBaseline,
        social_history: SocialHistoryPolicy::FromJoin,
        strict_human_presence: false,
    };
    alice
        .update_repo_policy(repo_a.path(), fresh_policy)
        .await
        .unwrap();
    alice
        .invite_member(repo_a.path(), &bob_inv, Role::Member)
        .await
        .unwrap();

    // Bob clones O1.
    let bob_o1 = bob.clone_repo(info.repo_id, repo_b.path()).await.unwrap();
    let o1_hex = bob_o1.checked_out_commit.unwrap();
    let o1_oid = gix::ObjectId::from_hex(o1_hex.as_bytes()).unwrap();

    // Import baseline O1 into Alice's local ODB (simulating Alice fetching/checking out O1
    // from the FreshBaseline epoch) and reset local refs/heads/main onto O1 while KEEPING
    // refs/heads/legacy and refs/tags/v0-secret locally, then commit A2 on top of O1 and push.
    let (o1_packs, o1_payload) = decrypt_server_packs_for_bob(&server, info.repo_id, &bob_vault);
    for pack in &o1_packs {
        ng_vcs::import_git_objects_bundle(repo_a.path(), pack, &o1_payload.refs).unwrap();
    }
    {
        let repo = gix::open(repo_a.path()).unwrap();
        let sig = gix::actor::Signature {
            name: "Alice".into(),
            email: "alice@local".into(),
            time: gix::date::Time {
                seconds: 1_766_580_020,
                offset: 0,
            },
        };
        let mut tbuf = Default::default();
        let sig_ref = sig.to_ref(&mut tbuf);
        repo.edit_references_as(
            [gix::refs::transaction::RefEdit::update(
                gix::refs::FullName::try_from("refs/heads/main").unwrap(),
                o1_oid,
                gix::refs::transaction::PreviousValue::Any,
                "reset main onto baseline O1",
            )],
            Some(sig_ref),
        )
        .unwrap();
        assert!(repo
            .try_find_reference("refs/heads/legacy")
            .unwrap()
            .is_some());
        assert!(repo
            .try_find_reference("refs/tags/v0-secret")
            .unwrap()
            .is_some());
    }
    let a2 = commit_files(
        repo_a.path(),
        "refs/heads/main",
        &[("a2.rs", b"pub fn a2() -> bool { true }\n")],
        "post-baseline commit A2",
        Some(o1_oid),
    );
    alice.push(repo_a.path(), None).await.unwrap();

    let forbidden: Vec<Vec<u8>> = vec![
        secret_payload.to_vec(),
        b"SECRET_MSG_V1".to_vec(),
        b"SECRET_MSG_V2".to_vec(),
        b"alice.secret@corp.invalid".to_vec(),
        c1.to_hex().to_string().into_bytes(),
        c2.to_hex().to_string().into_bytes(),
        c1.as_bytes().to_vec(),
        c2.as_bytes().to_vec(),
    ];

    // Check server packs and refs contain ONLY refs/heads/main -> A2 and zero leaks.
    let (packs, payload) = decrypt_server_packs_for_bob(&server, info.repo_id, &bob_vault);
    assert_eq!(payload.refs.len(), 1);
    assert_eq!(
        payload.refs.get("refs/heads/main").map(String::as_str),
        Some(a2.to_hex().to_string().as_str())
    );
    assert!(!payload.refs.contains_key("refs/heads/legacy"));
    assert!(!payload.refs.contains_key("refs/tags/v0-secret"));
    for (idx, pack) in packs.iter().enumerate() {
        assert_no_leaks(&format!("post-reset pack {idx}"), pack, &forbidden);
    }

    // Bob pulls A2 into repo_b and fresh-clones into repo_b_fresh.
    let pulled = bob.pull(repo_b.path()).await.unwrap();
    assert_eq!(pulled.checked_out_commit, Some(a2.to_hex().to_string()));
    let cloned = bob
        .clone_repo(info.repo_id, repo_b_fresh.path())
        .await
        .unwrap();
    assert_eq!(cloned.checked_out_commit, Some(a2.to_hex().to_string()));

    for (label, path) in [("pull", repo_b.path()), ("clone", repo_b_fresh.path())] {
        let hist = ng_vcs::list_commit_history(path, None, 50).unwrap();
        assert_eq!(
            hist.len(),
            2,
            "expected exactly 2 commits (O1 -> A2) after {label}, got {hist:?}"
        );
        assert_eq!(hist[0].oid, a2.to_hex().to_string());
        assert_eq!(hist[0].parents, vec![o1_hex.clone()]);
        assert_eq!(hist[1].oid, o1_hex);
        assert!(hist[1].parents.is_empty());

        let git = gix::open(path).unwrap();
        assert!(git
            .try_find_reference("refs/heads/legacy")
            .unwrap()
            .is_none());
        assert!(git
            .try_find_reference("refs/remotes/netground/legacy")
            .unwrap()
            .is_none());
        assert!(git
            .try_find_reference("refs/tags/v0-secret")
            .unwrap()
            .is_none());

        assert_eq!(
            std::fs::read_to_string(path.join("a2.rs")).unwrap(),
            "pub fn a2() -> bool { true }\n"
        );
        assert!(!path.join("secret.txt").exists());
        scan_git_objects_for_leaks(path, &forbidden);
    }
}

#[tokio::test]
async fn server_operations_reject_p2p_before_network_or_mutation() {
    let profile = TempDir::new().unwrap();
    let repo = TempDir::new().unwrap();
    let path = repo.path();
    let transport = MockTransport::new(Default::default());
    let client = NetgroundClient::new(
        transport.clone(),
        Arc::new(MemoryVault::default()),
        Arc::new(AllowAllGate),
        profile.path(),
    );
    client.init_identity(None).await.unwrap();
    client
        .init_repo(path, "local", RepoPolicy::default())
        .await
        .unwrap();
    let mut state = load_repo_state(path).unwrap();
    state.sync_mode = ng_core::RepoSyncMode::P2p;
    ng_core::save_repo_state(path, &state).unwrap();
    let archive = profile.path().join("sample.ngbak");
    transport.reset_calls();

    assert_eq!(client.repo_info(path).unwrap().repo_id, state.repo_id);
    assert!(client.state_root_fingerprint(path).is_ok());
    assert!(client.read_feed(path).await.unwrap().is_empty());
    macro_rules! denied {
        ($op:expr) => {
            assert!(
                matches!($op, Err(CoreError::InvalidArgument(_))),
                "{}",
                stringify!($op)
            )
        };
    }
    denied!(client.fetch(path).await);
    denied!(client.pull(path).await);
    denied!(client.preflight_push(path, None).await);
    denied!(client.push(path, None).await);
    denied!(client.send_chat_note(path, "hello").await);
    denied!(client.list_server_snapshots(path).await);
    denied!(client.create_server_snapshot(path, "test").await);
    denied!(client.export_cold_backup(path, &archive).await);
    denied!(client.update_repo_policy(path, RepoPolicy::default()).await);
    denied!(client.revoke_member(path, [0; 32]).await);
    denied!(
        client
            .invite_member(
                path,
                &client.export_member_invite_bundle().unwrap(),
                Role::Member
            )
            .await
    );
    denied!(
        client
            .init_repo(path, "overwrite", RepoPolicy::default())
            .await
    );
    denied!(client.clone_repo(state.repo_id, path).await);
    denied!(
        client
            .restore_cold_backup_with_gate(&archive, &[], "", path)
            .await
    );
    denied!(restore_cold_backup(&archive, &[], "", path));
    assert_eq!(transport.call_count(), 0);
    assert_eq!(load_repo_state(path).unwrap(), state);
    assert!(!archive.exists());
}
