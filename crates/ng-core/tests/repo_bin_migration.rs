//! Integration tests for versioned `.netground/repo.bin` (v1 legacy fallback + v2 magic header),
//! `RepoSyncMode` in `repos.json`, offline identity init, and P2P node seed persistence.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ng_core::{
    init_identity_local, load_or_create_p2p_node_seed, load_repo_state, repo_state_path,
    save_repo_state, CoreError, LocalStore, MemoryVault, RepoRegistryEntry, RepoSyncMode,
    SecretVault,
};
use ng_crypto::{
    create_initial_epoch, rotate_epoch, DeviceIdentity, EpochBundle, RepoPolicy, Role,
    UserRootIdentity,
};
use ng_social::{create_signed_event, SignedSocialEvent, SocialEventKind, SocialEventPayload};
use ng_sync::LocalStatePin;
use ng_vcs::{create_signed_manifest, ManifestPayload, PackRecord, SignedManifest};
use serde::Serialize;
use tempfile::TempDir;
use uuid::Uuid;

/// Exact Phase 1–3 `LocalRepoState` layout (no magic header, no `sync_mode` field).
#[derive(Serialize)]
struct LegacyLocalRepoStateV1 {
    repo_id: Uuid,
    repo_name: String,
    epochs: Vec<EpochBundle>,
    pin: LocalStatePin,
    known_oids: HashSet<String>,
    latest_manifest: Option<SignedManifest>,
    social_events: Vec<SignedSocialEvent>,
}

fn build_sample_state_parts() -> LegacyLocalRepoStateV1 {
    let repo_id = Uuid::new_v4();
    let repo_name = "legacy-repo".to_owned();
    let root = UserRootIdentity::generate();
    let device = DeviceIdentity::generate();
    let policy = RepoPolicy::default();

    let (e0, vcs0, soc0) = create_initial_epoch(repo_id, &root, &device, policy).unwrap();
    let member_hash = root.pubkey_hash();
    let (e1, _vcs1, _soc1) = rotate_epoch(
        &e0,
        std::slice::from_ref(&vcs0),
        std::slice::from_ref(&soc0),
        e0.members.clone(),
        policy,
        &device.signing,
        member_hash,
        &[member_hash],
    )
    .unwrap();

    let mut refs = BTreeMap::new();
    refs.insert(
        "refs/heads/main".to_owned(),
        "0123456789abcdef0123456789abcdef01234567".to_owned(),
    );
    let manifest = create_signed_manifest(
        repo_id,
        &vcs0,
        1,
        None,
        &ManifestPayload {
            repo_name: repo_name.clone(),
            refs,
            pack_manifest: vec![PackRecord {
                pack_id: [0x11; 32],
                epoch: 0,
                chunk_ids: vec![[0x22; 32]],
            }],
        },
        &device.signing,
        member_hash,
    )
    .unwrap();

    let event = create_signed_event(
        repo_id,
        &soc0,
        1,
        None,
        &SocialEventPayload {
            author_display_hint: "alice".to_owned(),
            created_at_unix: 1_700_000_000,
            kind: SocialEventKind::ChatNote {
                message: "hello legacy v1".to_owned(),
                mentions: vec![],
            },
        },
        &device.signing,
        member_hash,
    )
    .unwrap();

    let pin = LocalStatePin {
        repo_id,
        manifest_epoch: manifest.epoch,
        manifest_seq: manifest.seq,
        manifest_hash: manifest.state_hash(),
        social_seq: event.seq,
        social_hash: Some(event.event_hash()),
    };

    let mut known_oids = HashSet::new();
    known_oids.insert("0123456789abcdef0123456789abcdef01234567".to_owned());
    known_oids.insert("fedcba9876543210fedcba9876543210fedcba98".to_owned());

    // Ensure author is still active admin in both epochs for completeness.
    assert_eq!(e1.members[0].role, Role::Admin);

    LegacyLocalRepoStateV1 {
        repo_id,
        repo_name,
        epochs: vec![e0, e1],
        pin,
        known_oids,
        latest_manifest: Some(manifest),
        social_events: vec![event],
    }
}

fn write_raw_repo_bin(repo_dir: &TempDir, bytes: &[u8]) {
    let path = repo_state_path(repo_dir.path());
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, bytes).unwrap();
}

#[test]
fn legacy_v1_repo_bin_loads_with_server_mode_and_exact_fields() {
    let repo_dir = TempDir::new().unwrap();
    let legacy = build_sample_state_parts();
    let legacy_bytes = postcard::to_stdvec(&legacy).unwrap();
    assert!(
        !legacy_bytes.starts_with(b"NGRS"),
        "legacy v1 payload must not carry NGRS magic header"
    );

    write_raw_repo_bin(&repo_dir, &legacy_bytes);

    let loaded = load_repo_state(repo_dir.path()).unwrap();
    assert_eq!(loaded.sync_mode, RepoSyncMode::Server);
    assert_eq!(loaded.repo_id, legacy.repo_id);
    assert_eq!(loaded.repo_name, legacy.repo_name);
    assert_eq!(loaded.epochs, legacy.epochs);
    assert_eq!(loaded.pin, legacy.pin);
    assert_eq!(loaded.known_oids, legacy.known_oids);
    assert_eq!(loaded.latest_manifest, legacy.latest_manifest);
    assert_eq!(loaded.social_events, legacy.social_events);

    // Re-saving upgrades the on-disk file cleanly to v2.
    save_repo_state(repo_dir.path(), &loaded).unwrap();
    let upgraded_bytes = std::fs::read(repo_state_path(repo_dir.path())).unwrap();
    assert!(upgraded_bytes.starts_with(b"NGRS\x02"));

    let reloaded = load_repo_state(repo_dir.path()).unwrap();
    assert_eq!(reloaded, loaded);
}

#[test]
fn save_repo_state_writes_v2_magic_header_and_roundtrips_sync_modes() {
    let repo_dir = TempDir::new().unwrap();
    let legacy = build_sample_state_parts();
    write_raw_repo_bin(&repo_dir, &postcard::to_stdvec(&legacy).unwrap());

    let mut state = load_repo_state(repo_dir.path()).unwrap();
    state.sync_mode = RepoSyncMode::Server;
    save_repo_state(repo_dir.path(), &state).unwrap();
    let server_bytes = std::fs::read(repo_state_path(repo_dir.path())).unwrap();
    assert!(server_bytes.starts_with(b"NGRS\x02"));
    assert_eq!(
        load_repo_state(repo_dir.path()).unwrap().sync_mode,
        RepoSyncMode::Server
    );

    state.sync_mode = RepoSyncMode::P2p;
    save_repo_state(repo_dir.path(), &state).unwrap();
    let p2p_bytes = std::fs::read(repo_state_path(repo_dir.path())).unwrap();
    assert!(p2p_bytes.starts_with(b"NGRS\x02"));
    let reloaded = load_repo_state(repo_dir.path()).unwrap();
    assert_eq!(reloaded.sync_mode, RepoSyncMode::P2p);
    assert_eq!(reloaded, state);
}

#[test]
fn unknown_or_truncated_repo_bin_version_fails_cleanly() {
    let repo_dir = TempDir::new().unwrap();
    let legacy_bytes = postcard::to_stdvec(&build_sample_state_parts()).unwrap();

    // Unknown future version 0x63 (99) followed by valid legacy bytes must NOT fall back to v1.
    let mut future = b"NGRS\x63".to_vec();
    future.extend_from_slice(&legacy_bytes);
    write_raw_repo_bin(&repo_dir, &future);
    let err = load_repo_state(repo_dir.path()).unwrap_err();
    match err {
        CoreError::Store(msg) => {
            assert!(
                msg.contains("unsupported repo.bin version"),
                "unexpected error message: {msg}"
            );
            assert!(msg.contains("99"), "expected version number in: {msg}");
        }
        other => panic!("expected CoreError::Store, got {other:?}"),
    }

    // Magic header present with version 1 (not v2) must NOT fall back to v1.
    let mut bad_v1 = b"NGRS\x01".to_vec();
    bad_v1.extend_from_slice(&legacy_bytes);
    write_raw_repo_bin(&repo_dir, &bad_v1);
    let err = load_repo_state(repo_dir.path()).unwrap_err();
    assert!(matches!(
        err,
        CoreError::Store(ref msg) if msg.contains("unsupported repo.bin version")
    ));

    // Truncated magic header without version byte must fail cleanly.
    write_raw_repo_bin(&repo_dir, b"NGRS");
    let err = load_repo_state(repo_dir.path()).unwrap_err();
    assert!(matches!(
        err,
        CoreError::Store(ref msg) if msg.contains("unsupported repo.bin version")
    ));

    // Trailing garbage appended to a valid v2 payload must fail cleanly.
    write_raw_repo_bin(&repo_dir, &legacy_bytes);
    let valid = load_repo_state(repo_dir.path()).unwrap();
    save_repo_state(repo_dir.path(), &valid).unwrap();
    let mut with_trailing = std::fs::read(repo_state_path(repo_dir.path())).unwrap();
    with_trailing.push(0xAA);
    write_raw_repo_bin(&repo_dir, &with_trailing);
    let err = load_repo_state(repo_dir.path()).unwrap_err();
    assert!(matches!(err, CoreError::Store(_)));
}

#[test]
fn legacy_repos_json_without_sync_mode_deserializes_as_server() {
    let state_dir = TempDir::new().unwrap();
    let repo_id = Uuid::new_v4();
    let local_path = PathBuf::from("C:/repos/legacy");
    let legacy_json = serde_json::json!([
        {
            "repo_id": repo_id,
            "repo_name": "legacy-json-repo",
            "local_path": local_path,
        }
    ]);
    std::fs::write(
        state_dir.path().join("repos.json"),
        serde_json::to_vec_pretty(&legacy_json).unwrap(),
    )
    .unwrap();

    let store = LocalStore::new(state_dir.path());
    let entries = store.list_repos().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].repo_id, repo_id);
    assert_eq!(entries[0].repo_name, "legacy-json-repo");
    assert_eq!(entries[0].local_path, local_path);
    assert_eq!(entries[0].sync_mode, RepoSyncMode::Server);

    let p2p_id = Uuid::new_v4();
    store
        .register_repo(RepoRegistryEntry {
            repo_id: p2p_id,
            repo_name: "p2p-repo".to_owned(),
            local_path: PathBuf::from("C:/repos/p2p"),
            sync_mode: RepoSyncMode::P2p,
        })
        .unwrap();

    let updated = store.list_repos().unwrap();
    assert_eq!(updated.len(), 2);
    assert_eq!(updated[0].sync_mode, RepoSyncMode::Server);
    assert_eq!(updated[1].repo_id, p2p_id);
    assert_eq!(updated[1].sync_mode, RepoSyncMode::P2p);
}

#[test]
fn init_identity_local_and_p2p_node_seed_work_offline() {
    let state_dir = TempDir::new().unwrap();
    let vault: Arc<dyn SecretVault> = Arc::new(MemoryVault::new());

    let (bundle, root) = init_identity_local(&vault, state_dir.path()).unwrap();
    assert_eq!(bundle.pubkey_hash, root.pubkey_hash());
    assert_eq!(bundle.user_public, root.public_bundle());
    assert_eq!(
        vault.load_root_public().unwrap(),
        Some(bundle.user_public.clone())
    );
    assert_eq!(
        vault.load_root_identity().unwrap().unwrap().pubkey_hash(),
        root.pubkey_hash()
    );
    assert_eq!(
        vault
            .load_device_identity()
            .unwrap()
            .unwrap()
            .public_bundle(),
        bundle.device_public
    );

    let saved_public = LocalStore::new(state_dir.path())
        .load_identity_public()
        .unwrap()
        .unwrap();
    assert_eq!(saved_public.user_public, bundle.user_public);
    assert_eq!(saved_public.device_public, bundle.device_public);

    let seed_first = load_or_create_p2p_node_seed(state_dir.path()).unwrap();
    assert!(seed_first.iter().any(|&b| b != 0));
    let seed_path = state_dir.path().join("p2p_node.seed");
    let raw = std::fs::read(&seed_path).unwrap();
    assert_eq!(raw.as_slice(), seed_first.as_slice());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&seed_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    let seed_second = load_or_create_p2p_node_seed(state_dir.path()).unwrap();
    assert_eq!(*seed_second, *seed_first);

    // Reject wrong-length seed file.
    write_seed_fixture(&seed_path, &[0x55u8; 16]);
    assert!(matches!(
        load_or_create_p2p_node_seed(state_dir.path()),
        Err(CoreError::Store(ref msg)) if msg.contains("expected 32 bytes")
    ));

    // Reject all-zero seed file.
    write_seed_fixture(&seed_path, &[0u8; 32]);
    assert!(matches!(
        load_or_create_p2p_node_seed(state_dir.path()),
        Err(CoreError::Store(ref msg)) if msg.contains("all zeros")
    ));
}

fn write_seed_fixture(path: &Path, bytes: &[u8]) {
    std::fs::write(path, bytes).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn load_or_create_p2p_node_seed_is_race_free_across_threads() {
    let state_dir = TempDir::new().unwrap();
    let thread_count = 8usize;
    let barrier = Arc::new(std::sync::Barrier::new(thread_count));
    let mut handles = Vec::with_capacity(thread_count);

    for _ in 0..thread_count {
        let dir = state_dir.path().to_path_buf();
        let gate = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            gate.wait();
            load_or_create_p2p_node_seed(&dir)
        }));
    }

    let seeds: Vec<[u8; 32]> = handles
        .into_iter()
        .map(|h| *h.join().unwrap().unwrap())
        .collect();
    let winning = seeds[0];
    assert!(winning.iter().any(|&b| b != 0));
    for (idx, seed) in seeds.iter().enumerate() {
        assert_eq!(*seed, winning, "thread {idx} observed a divergent seed");
    }

    let on_disk = std::fs::read(state_dir.path().join("p2p_node.seed")).unwrap();
    assert_eq!(on_disk.as_slice(), &winning);

    let leftovers: Vec<_> = std::fs::read_dir(state_dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .filter(|name| name.to_string_lossy().ends_with(".tmp"))
        .collect();
    assert!(
        leftovers.is_empty(),
        "unexpected temp files left behind: {leftovers:?}"
    );
}

#[test]
fn load_or_create_p2p_node_seed_rejects_oversized_non_regular_and_symlink() {
    let state_dir = TempDir::new().unwrap();
    let seed_path = state_dir.path().join("p2p_node.seed");

    // Oversized file (64 KiB) must be rejected cleanly with bounded 33-byte read.
    write_seed_fixture(&seed_path, &vec![0xABu8; 64 * 1024]);
    let err = load_or_create_p2p_node_seed(state_dir.path()).unwrap_err();
    match err {
        CoreError::Store(msg) => {
            assert!(msg.contains("expected 32 bytes"), "unexpected error: {msg}");
            assert!(msg.contains("33+"), "expected bounded read marker: {msg}");
        }
        other => panic!("expected CoreError::Store, got {other:?}"),
    }
    std::fs::remove_file(&seed_path).unwrap();

    // Directory (non-regular file) must be rejected cleanly.
    std::fs::create_dir(&seed_path).unwrap();
    let err = load_or_create_p2p_node_seed(state_dir.path()).unwrap_err();
    assert!(matches!(
        err,
        CoreError::Store(ref msg) if msg.contains("non-regular")
    ));
    std::fs::remove_dir(&seed_path).unwrap();

    // Valid target referenced via symlink must be rejected.
    let target_path = state_dir.path().join("real.seed");
    write_seed_fixture(&target_path, &[0x42u8; 32]);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::os::unix::fs::symlink(&target_path, &seed_path).unwrap();
        let err = load_or_create_p2p_node_seed(state_dir.path()).unwrap_err();
        assert!(matches!(
            err,
            CoreError::Store(ref msg) if msg.contains("symlink")
        ));
        std::fs::remove_file(&seed_path).unwrap();

        // Group/other readable mode must be rejected on Unix.
        std::fs::copy(&target_path, &seed_path).unwrap();
        std::fs::set_permissions(&seed_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = load_or_create_p2p_node_seed(state_dir.path()).unwrap_err();
        assert!(matches!(
            err,
            CoreError::Store(ref msg) if msg.contains("insecure permissions")
        ));
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_file(&target_path, &seed_path).is_ok() {
            let err = load_or_create_p2p_node_seed(state_dir.path()).unwrap_err();
            assert!(matches!(
                err,
                CoreError::Store(ref msg)
                    if msg.contains("symlink") || msg.contains("reparse point")
            ));
        }
    }
}
