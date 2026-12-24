use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use gix::objs::tree::EntryKind;
use gix::prelude::Write as _;
use gix::refs::transaction::PreviousValue;
use ng_crypto::{CryptoError, HybridSigningKeypair, VcsEpochKey};
use ng_vcs::{
    checkout_ref_to_worktree, create_signed_manifest, decrypt_and_join_pack,
    export_git_objects_bundle, import_git_objects_bundle, split_and_encrypt_pack,
    verify_and_decrypt_manifest, EncryptedBlobChunk, ManifestPayload, PackRecord, VcsError,
    MAX_CHUNK_BYTES,
};
use tempfile::TempDir;
use uuid::Uuid;

fn test_sig() -> gix::actor::Signature {
    gix::actor::Signature {
        name: "Dev".into(),
        email: "dev@example.invalid".into(),
        time: gix::date::Time {
            seconds: 1_700_000_000,
            offset: 0,
        },
    }
}

fn commit_files(
    repo: &gix::Repository,
    branch_ref: &str,
    files: &[(&str, &[u8])],
    message: &str,
    parent: Option<gix::ObjectId>,
) -> gix::ObjectId {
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
    let sig = test_sig();
    let mut time_buf = Default::default();
    let sig_ref = sig.to_ref(&mut time_buf);
    let parents: Vec<gix::ObjectId> = parent.into_iter().collect();
    let commit_id = repo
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
    commit_id
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn init_repo(dir: &Path) -> gix::Repository {
    gix::init(dir).unwrap()
}

fn chunks_map(chunks: Vec<EncryptedBlobChunk>) -> HashMap<[u8; 32], EncryptedBlobChunk> {
    chunks.into_iter().map(|c| (c.blob_id, c)).collect()
}

fn keys_map(key: VcsEpochKey) -> HashMap<u64, VcsEpochKey> {
    HashMap::from([(key.epoch, key)])
}

#[test]
fn git_repo_packs_encrypts_verifies_manifest_and_restores_into_fresh_clone() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let repo_a = init_repo(dir_a.path());

    let commit_oid = commit_files(
        &repo_a,
        "refs/heads/main",
        &[
            (
                "secret_file.rs",
                b"pub const CODE: &str = \"secret-netground-code\";\n",
            ),
            ("nested/info.txt", b"nested-payload-value"),
        ],
        "initial secret commit",
        None,
    );

    let repo_id = Uuid::new_v4();
    let epoch_key = VcsEpochKey::generate(0);
    let signer = HybridSigningKeypair::generate();
    let author_hash = *blake3::hash(b"alice-author").as_bytes();

    let (bundle, refs, exported_oids) =
        export_git_objects_bundle(dir_a.path(), &HashSet::new()).unwrap();
    assert!(!bundle.is_empty());
    assert_eq!(
        refs.get("refs/heads/main").map(String::as_str),
        Some(commit_oid.to_hex().to_string().as_str())
    );
    assert!(exported_oids.contains(&commit_oid.to_hex().to_string()));

    let (chunk_ids, chunks) = split_and_encrypt_pack(repo_id, &epoch_key, &bundle).unwrap();
    let pack_id = *blake3::hash(&bundle).as_bytes();

    for chunk in &chunks {
        assert!(!contains_bytes(
            &chunk.envelope.ciphertext,
            b"secret-netground-code"
        ));
        assert!(!contains_bytes(
            &chunk.envelope.ciphertext,
            b"secret_file.rs"
        ));
        assert!(!contains_bytes(
            &chunk.envelope.ciphertext,
            b"initial secret commit"
        ));
    }

    let manifest_payload = ManifestPayload {
        repo_name: "top-secret-repo".to_string(),
        refs: refs.clone(),
        pack_manifest: vec![PackRecord {
            pack_id,
            epoch: epoch_key.epoch,
            chunk_ids: chunk_ids.clone(),
        }],
    };
    let manifest = create_signed_manifest(
        repo_id,
        &epoch_key,
        0,
        None,
        &manifest_payload,
        &signer,
        author_hash,
    )
    .unwrap();

    assert!(!contains_bytes(
        &manifest.encrypted_payload.ciphertext,
        b"top-secret-repo"
    ));
    assert!(!contains_bytes(
        &manifest.encrypted_payload.ciphertext,
        b"main"
    ));

    let fp = manifest.state_root_fingerprint();
    assert_eq!(fp.len(), 16);
    assert!(fp
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    assert_eq!(
        fp,
        format!(
            "{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            manifest.state_hash()[0],
            manifest.state_hash()[1],
            manifest.state_hash()[2],
            manifest.state_hash()[3],
            manifest.state_hash()[4],
            manifest.state_hash()[5],
            manifest.state_hash()[6],
            manifest.state_hash()[7]
        )
    );

    let keys = keys_map(epoch_key);
    let verified_payload =
        verify_and_decrypt_manifest(&manifest, &keys, signer.verifying_key()).unwrap();
    assert_eq!(verified_payload, manifest_payload);

    let chunk_store = chunks_map(chunks);
    let recovered_bundle = decrypt_and_join_pack(
        repo_id,
        &keys,
        &verified_payload.pack_manifest[0].chunk_ids,
        &chunk_store,
    )
    .unwrap();
    assert_eq!(recovered_bundle, bundle);

    import_git_objects_bundle(dir_b.path(), &recovered_bundle, &verified_payload.refs).unwrap();

    let repo_b = gix::open(dir_b.path()).unwrap();
    let remote_ref = repo_b
        .find_reference("refs/remotes/netground/main")
        .unwrap();
    assert_eq!(remote_ref.id().detach(), commit_oid);

    let checked_out_oid =
        checkout_ref_to_worktree(dir_b.path(), "refs/remotes/netground/main").unwrap();
    assert_eq!(checked_out_oid, commit_oid.to_hex().to_string());
    assert_eq!(
        std::fs::read_to_string(dir_b.path().join("secret_file.rs")).unwrap(),
        "pub const CODE: &str = \"secret-netground-code\";\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir_b.path().join("nested/info.txt")).unwrap(),
        "nested-payload-value"
    );
}

#[test]
fn large_payload_splits_into_bounded_chunks_and_deduplicates_identical_blocks() {
    let repo_id = Uuid::new_v4();
    let key = VcsEpochKey::generate(3);

    let block_a = vec![0x41u8; MAX_CHUNK_BYTES];
    let block_b = vec![0x42u8; 256];
    let mut raw = Vec::with_capacity(MAX_CHUNK_BYTES * 2 + 256);
    raw.extend_from_slice(&block_a);
    raw.extend_from_slice(&block_a);
    raw.extend_from_slice(&block_b);

    let (ordered_ids, chunks) = split_and_encrypt_pack(repo_id, &key, &raw).unwrap();
    assert_eq!(ordered_ids.len(), 3);
    assert_eq!(ordered_ids[0], ordered_ids[1]);
    assert_ne!(ordered_ids[0], ordered_ids[2]);
    assert_eq!(chunks.len(), 2);

    let joined =
        decrypt_and_join_pack(repo_id, &keys_map(key), &ordered_ids, &chunks_map(chunks)).unwrap();
    assert_eq!(joined, raw);
}

#[test]
fn tampered_chunk_blob_id_is_rejected() {
    let repo_id = Uuid::new_v4();
    let key = VcsEpochKey::generate(1);

    let mut raw = vec![0x11u8; MAX_CHUNK_BYTES];
    raw.extend(vec![0x22u8; 1024]);

    let (ordered_ids, chunks) = split_and_encrypt_pack(repo_id, &key, &raw).unwrap();
    assert_eq!(ordered_ids.len(), 2);

    let mut store = chunks_map(chunks);
    // Substitute valid ciphertext from chunk 1 under chunk 0's blob_id so AEAD passes
    // and only the keyed-dedup blob_id verification catches the swap.
    let mut substituted = store.get(&ordered_ids[1]).unwrap().clone();
    substituted.blob_id = ordered_ids[0];
    store.insert(ordered_ids[0], substituted);

    let err = decrypt_and_join_pack(repo_id, &keys_map(key), &ordered_ids, &store).unwrap_err();
    assert!(
        matches!(err, VcsError::ChunkIntegrityMismatch { .. }),
        "expected ChunkIntegrityMismatch, got {err:?}"
    );
}

#[test]
fn missing_chunk_is_rejected() {
    let repo_id = Uuid::new_v4();
    let key = VcsEpochKey::generate(0);
    let (ordered_ids, chunks) = split_and_encrypt_pack(repo_id, &key, b"hello world").unwrap();
    let mut store = chunks_map(chunks);
    store.remove(&ordered_ids[0]);

    let err = decrypt_and_join_pack(repo_id, &keys_map(key), &ordered_ids, &store).unwrap_err();
    assert!(
        matches!(err, VcsError::MissingChunk(_)),
        "expected MissingChunk, got {err:?}"
    );
}

#[test]
fn wrong_epoch_key_rejects_chunk_and_manifest() {
    let repo_id = Uuid::new_v4();
    let right_key = VcsEpochKey::generate(2);
    let wrong_key = VcsEpochKey::generate(2);
    let signer = HybridSigningKeypair::generate();

    let (ordered_ids, chunks) = split_and_encrypt_pack(repo_id, &right_key, b"classified").unwrap();
    let chunk_err = decrypt_and_join_pack(
        repo_id,
        &keys_map(wrong_key.clone()),
        &ordered_ids,
        &chunks_map(chunks),
    )
    .unwrap_err();
    assert!(
        matches!(
            chunk_err,
            VcsError::Crypto(CryptoError::AuthenticationFailed)
        ),
        "expected AuthenticationFailed for chunk, got {chunk_err:?}"
    );

    let payload = ManifestPayload {
        repo_name: "vault".into(),
        refs: BTreeMap::new(),
        pack_manifest: Vec::new(),
    };
    let manifest =
        create_signed_manifest(repo_id, &right_key, 0, None, &payload, &signer, [0xAA; 32])
            .unwrap();
    let manifest_err =
        verify_and_decrypt_manifest(&manifest, &keys_map(wrong_key), signer.verifying_key())
            .unwrap_err();
    assert!(
        matches!(
            manifest_err,
            VcsError::Crypto(CryptoError::AuthenticationFailed)
        ),
        "expected AuthenticationFailed for manifest, got {manifest_err:?}"
    );
}

#[test]
fn tampered_manifest_signature_or_header_is_rejected() {
    let repo_id = Uuid::new_v4();
    let key = VcsEpochKey::generate(0);
    let signer = HybridSigningKeypair::generate();
    let other_signer = HybridSigningKeypair::generate();
    let payload = ManifestPayload {
        repo_name: "alpha".into(),
        refs: BTreeMap::from([("refs/heads/main".into(), "a".repeat(40))]),
        pack_manifest: Vec::new(),
    };

    let manifest =
        create_signed_manifest(repo_id, &key, 4, None, &payload, &signer, [0x42; 32]).unwrap();
    let keys = keys_map(key);

    let mut bad_sig = manifest.clone();
    bad_sig.signature.mldsa_sig[0] ^= 0x01;
    let err = verify_and_decrypt_manifest(&bad_sig, &keys, signer.verifying_key()).unwrap_err();
    assert!(matches!(
        err,
        VcsError::Crypto(CryptoError::InvalidSignature)
    ));

    let mut bad_seq = manifest.clone();
    bad_seq.seq = 5;
    let err = verify_and_decrypt_manifest(&bad_seq, &keys, signer.verifying_key()).unwrap_err();
    assert!(matches!(
        err,
        VcsError::Crypto(CryptoError::InvalidSignature)
    ));

    let err =
        verify_and_decrypt_manifest(&manifest, &keys, other_signer.verifying_key()).unwrap_err();
    assert!(matches!(
        err,
        VcsError::Crypto(CryptoError::InvalidSignature)
    ));
}

#[test]
fn chunk_cross_repo_replay_is_rejected() {
    let repo_a = Uuid::new_v4();
    let repo_b = Uuid::new_v4();
    let key = VcsEpochKey::generate(0);
    let (ordered_ids, chunks) = split_and_encrypt_pack(repo_a, &key, b"repo-a-only").unwrap();
    let err = decrypt_and_join_pack(repo_b, &keys_map(key), &ordered_ids, &chunks_map(chunks))
        .unwrap_err();
    assert!(matches!(
        err,
        VcsError::Crypto(CryptoError::AuthenticationFailed)
    ));
}

#[test]
fn manifest_header_repo_id_tamper_is_rejected() {
    let repo_a = Uuid::new_v4();
    let repo_b = Uuid::new_v4();
    let key = VcsEpochKey::generate(0);
    let signer = HybridSigningKeypair::generate();
    let payload = ManifestPayload {
        repo_name: "repo-a".into(),
        refs: BTreeMap::new(),
        pack_manifest: Vec::new(),
    };

    let m_a = create_signed_manifest(repo_a, &key, 0, None, &payload, &signer, [0x10; 32]).unwrap();
    let mut forged = m_a.clone();
    forged.repo_id = repo_b;
    let err =
        verify_and_decrypt_manifest(&forged, &keys_map(key), signer.verifying_key()).unwrap_err();
    assert!(matches!(
        err,
        VcsError::Crypto(CryptoError::InvalidSignature)
    ));
}

#[test]
fn incremental_export_skips_known_oids_and_preserves_tag_and_chained_manifest() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let repo_a = init_repo(dir_a.path());

    let c1 = commit_files(
        &repo_a,
        "refs/heads/main",
        &[("app.txt", b"version-1")],
        "c1",
        None,
    );
    let sig = test_sig();
    let mut time_buf = Default::default();
    let sig_ref = sig.to_ref(&mut time_buf);
    let tag_ref = repo_a
        .tag(
            "v1.0",
            c1,
            gix::objs::Kind::Commit,
            Some(sig_ref),
            "release 1.0",
            PreviousValue::MustNotExist,
        )
        .unwrap();
    let tag_oid = tag_ref.id().detach();

    let mut known_oids = HashSet::new();
    let (bundle1, refs1, exported1) = export_git_objects_bundle(dir_a.path(), &known_oids).unwrap();
    assert!(exported1.contains(&c1.to_hex().to_string()));
    assert!(exported1.contains(&tag_oid.to_hex().to_string()));
    assert_eq!(
        refs1.get("refs/tags/v1.0").map(String::as_str),
        Some(tag_oid.to_hex().to_string().as_str())
    );
    known_oids.extend(exported1);

    let c2 = commit_files(
        &repo_a,
        "refs/heads/main",
        &[("app.txt", b"version-2")],
        "c2",
        Some(c1),
    );
    let (bundle2, refs2, exported2) = export_git_objects_bundle(dir_a.path(), &known_oids).unwrap();
    assert!(exported2.contains(&c2.to_hex().to_string()));
    assert!(!exported2.contains(&c1.to_hex().to_string()));
    assert!(!exported2.contains(&tag_oid.to_hex().to_string()));

    let repo_id = Uuid::new_v4();
    let key = VcsEpochKey::generate(0);
    let signer = HybridSigningKeypair::generate();

    let m0 = create_signed_manifest(
        repo_id,
        &key,
        0,
        None,
        &ManifestPayload {
            repo_name: "inc".into(),
            refs: refs1.clone(),
            pack_manifest: Vec::new(),
        },
        &signer,
        [1u8; 32],
    )
    .unwrap();
    let m1 = create_signed_manifest(
        repo_id,
        &key,
        1,
        Some(m0.state_hash()),
        &ManifestPayload {
            repo_name: "inc".into(),
            refs: refs2.clone(),
            pack_manifest: Vec::new(),
        },
        &signer,
        [1u8; 32],
    )
    .unwrap();
    assert_eq!(m1.prev_state_hash, Some(m0.state_hash()));
    assert_ne!(m0.state_hash(), m1.state_hash());

    import_git_objects_bundle(dir_b.path(), &bundle1, &refs1).unwrap();
    import_git_objects_bundle(dir_b.path(), &bundle2, &refs2).unwrap();

    let repo_b = gix::open(dir_b.path()).unwrap();
    assert_eq!(
        repo_b
            .find_reference("refs/tags/v1.0")
            .unwrap()
            .id()
            .detach(),
        tag_oid
    );
    assert_eq!(
        repo_b
            .find_reference("refs/remotes/netground/main")
            .unwrap()
            .id()
            .detach(),
        c2
    );
    checkout_ref_to_worktree(dir_b.path(), "refs/remotes/netground/main").unwrap();
    assert_eq!(
        std::fs::read_to_string(dir_b.path().join("app.txt")).unwrap(),
        "version-2"
    );
}

#[test]
fn import_rejects_corrupted_bundle_oid_mismatch_and_invalid_ref_name() {
    let dir_a = TempDir::new().unwrap();
    let dir_b = TempDir::new().unwrap();
    let repo_a = init_repo(dir_a.path());
    commit_files(
        &repo_a,
        "refs/heads/main",
        &[("file.txt", b"hello-integrity")],
        "init",
        None,
    );
    let (bundle, refs, _) = export_git_objects_bundle(dir_a.path(), &HashSet::new()).unwrap();

    let mut corrupted = bundle.clone();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 0xFF;

    let err = import_git_objects_bundle(dir_b.path(), &corrupted, &refs).unwrap_err();
    assert!(
        matches!(err, VcsError::ObjectIdMismatch { .. }),
        "expected ObjectIdMismatch, got {err:?}"
    );
    let repo_b = gix::open(dir_b.path()).unwrap();
    assert!(repo_b
        .try_find_reference("refs/remotes/netground/main")
        .unwrap()
        .is_none());

    let bad_refs = BTreeMap::from([(
        "refs/heads/../evil".to_string(),
        refs.values().next().unwrap().clone(),
    )]);
    let err = import_git_objects_bundle(dir_b.path(), &bundle, &bad_refs).unwrap_err();
    assert!(
        matches!(err, VcsError::InvalidRefName(_)),
        "expected InvalidRefName, got {err:?}"
    );
}

#[test]
fn checkout_rejects_path_traversal_in_tree() {
    let dir = TempDir::new().unwrap();
    let repo = init_repo(dir.path());
    let blob_id = repo.write_blob(b"pwned").unwrap().detach();

    // Craft a raw Git tree containing an illegal ".." entry directly in the ODB.
    let mut raw_tree = Vec::new();
    raw_tree.extend_from_slice(b"100644 ..\0");
    raw_tree.extend_from_slice(blob_id.as_bytes());
    let tree_id =
        gix::objs::compute_hash(repo.object_hash(), gix::objs::Kind::Tree, &raw_tree).unwrap();
    repo.objects
        .write_buf_with_known_id(gix::objs::Kind::Tree, &raw_tree, tree_id)
        .unwrap();

    let sig = test_sig();
    let mut time_buf = Default::default();
    let sig_ref = sig.to_ref(&mut time_buf);
    repo.commit_as(
        sig_ref,
        sig_ref,
        "refs/remotes/netground/main",
        "malicious tree",
        tree_id,
        Vec::<gix::ObjectId>::new(),
    )
    .unwrap();

    let err = checkout_ref_to_worktree(dir.path(), "refs/remotes/netground/main").unwrap_err();
    assert!(
        matches!(err, VcsError::InvalidPath(_)),
        "expected InvalidPath, got {err:?}"
    );
}

fn encode_test_bundle(objects: &[(gix::ObjectId, gix::objs::Kind, Vec<u8>)]) -> Vec<u8> {
    let mut bundle = Vec::new();
    bundle.extend_from_slice(b"NGOBJ01\0");
    bundle.extend_from_slice(&(objects.len() as u32).to_be_bytes());
    for (oid, kind, data) in objects {
        let oid_bytes = oid.as_bytes();
        bundle.push(oid_bytes.len() as u8);
        bundle.extend_from_slice(oid_bytes);
        let kind_byte = match kind {
            gix::objs::Kind::Commit => 1u8,
            gix::objs::Kind::Tree => 2u8,
            gix::objs::Kind::Blob => 3u8,
            gix::objs::Kind::Tag => 4u8,
        };
        bundle.push(kind_byte);
        bundle.extend_from_slice(&(data.len() as u64).to_be_bytes());
        bundle.extend_from_slice(data);
    }
    bundle
}

#[test]
fn checkout_rejects_windows_git_aliases_and_reserved_names() {
    let bad_names = [
        ".git",
        ".GIT",
        ".git.",
        ".git ",
        ".GIT.",
        ".git. ",
        ".netground",
        ".NETGROUND",
        ".netground.",
        ".netground ",
        "netgro~1",
        "NETGRO~2",
        "netgro~1.txt",
        "netgro~1 .txt",
        ". ",
        ".. ",
        "GIT~1",
        "git~2",
        "GIT~1.bak",
        "git~1 .bak",
        "CON",
        "CON .txt",
        "PRN",
        "AUX",
        "AUX .rs",
        "NUL.txt",
        "COM1",
        "LPT9.rs",
    ];
    for name in bad_names {
        let dir = TempDir::new().unwrap();
        let repo = init_repo(dir.path());
        let blob_id = repo.write_blob(b"pwned").unwrap().detach();

        let mut raw_tree = Vec::new();
        raw_tree.extend_from_slice(format!("100644 {name}\0").as_bytes());
        raw_tree.extend_from_slice(blob_id.as_bytes());
        let tree_id =
            gix::objs::compute_hash(repo.object_hash(), gix::objs::Kind::Tree, &raw_tree).unwrap();
        repo.objects
            .write_buf_with_known_id(gix::objs::Kind::Tree, &raw_tree, tree_id)
            .unwrap();

        let sig = test_sig();
        let mut time_buf = Default::default();
        let sig_ref = sig.to_ref(&mut time_buf);
        repo.commit_as(
            sig_ref,
            sig_ref,
            "refs/remotes/netground/main",
            "malicious alias tree",
            tree_id,
            Vec::<gix::ObjectId>::new(),
        )
        .unwrap();

        let err = checkout_ref_to_worktree(dir.path(), "refs/remotes/netground/main").unwrap_err();
        assert!(
            matches!(err, VcsError::InvalidPath(_)),
            "expected InvalidPath for {name:?}, got {err:?}"
        );
    }
}

#[cfg(any(unix, windows))]
fn try_create_dir_symlink(link: &Path, target: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(target, link).is_ok()
    }
}

#[cfg(any(unix, windows))]
fn try_create_file_symlink(link: &Path, target: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link).is_ok()
    }
}

#[cfg(windows)]
fn try_create_windows_junction(link: &Path, target: &Path) -> bool {
    std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[test]
fn checkout_rejects_preexisting_symlink_ancestor_and_target() {
    let dir = TempDir::new().unwrap();
    let outside = TempDir::new().unwrap();
    let outside_target = outside.path().join("target.txt");
    std::fs::write(&outside_target, b"original-outside").unwrap();

    let repo = init_repo(dir.path());
    let link_dir = dir.path().join("linked_dir");
    if try_create_dir_symlink(&link_dir, outside.path()) {
        let blob_id = repo.write_blob(b"overwritten").unwrap().detach();
        let mut editor = repo.empty_tree().edit().unwrap();
        editor
            .upsert("linked_dir/escape.txt", EntryKind::Blob, blob_id)
            .unwrap();
        let tree_id = editor.write().unwrap().detach();
        let sig = test_sig();
        let mut time_buf = Default::default();
        let sig_ref = sig.to_ref(&mut time_buf);
        repo.commit_as(
            sig_ref,
            sig_ref,
            "refs/remotes/netground/dir_test",
            "dir symlink test",
            tree_id,
            Vec::<gix::ObjectId>::new(),
        )
        .unwrap();
        let err =
            checkout_ref_to_worktree(dir.path(), "refs/remotes/netground/dir_test").unwrap_err();
        assert!(
            matches!(err, VcsError::InvalidPath(_)),
            "expected InvalidPath for symlink ancestor dir, got {err:?}"
        );
        assert!(!outside.path().join("escape.txt").exists());
    } else {
        eprintln!("SKIPPED dir symlink sub-check: OS denied unprivileged symlink creation");
    }

    #[cfg(windows)]
    {
        let junction_dir = dir.path().join("junction_dir");
        assert!(
            try_create_windows_junction(&junction_dir, outside.path()),
            "failed to create Windows directory junction for test"
        );
        let blob_id = repo.write_blob(b"junction-pwned").unwrap().detach();
        let mut editor = repo.empty_tree().edit().unwrap();
        editor
            .upsert("junction_dir/escape.txt", EntryKind::Blob, blob_id)
            .unwrap();
        let tree_id = editor.write().unwrap().detach();
        let sig = test_sig();
        let mut time_buf = Default::default();
        let sig_ref = sig.to_ref(&mut time_buf);
        repo.commit_as(
            sig_ref,
            sig_ref,
            "refs/remotes/netground/junction_test",
            "junction test",
            tree_id,
            Vec::<gix::ObjectId>::new(),
        )
        .unwrap();
        let err = checkout_ref_to_worktree(dir.path(), "refs/remotes/netground/junction_test")
            .unwrap_err();
        assert!(
            matches!(err, VcsError::InvalidPath(_)),
            "expected InvalidPath for junction ancestor dir, got {err:?}"
        );
        assert!(!outside.path().join("escape.txt").exists());
        let _ = std::fs::remove_dir(&junction_dir);
    }

    let link_file = dir.path().join("linked_file.txt");
    if try_create_file_symlink(&link_file, &outside_target) {
        let blob_id = repo.write_blob(b"overwritten").unwrap().detach();
        let mut editor = repo.empty_tree().edit().unwrap();
        editor
            .upsert("linked_file.txt", EntryKind::Blob, blob_id)
            .unwrap();
        let tree_id = editor.write().unwrap().detach();
        let sig = test_sig();
        let mut time_buf = Default::default();
        let sig_ref = sig.to_ref(&mut time_buf);
        repo.commit_as(
            sig_ref,
            sig_ref,
            "refs/remotes/netground/file_test",
            "file symlink test",
            tree_id,
            Vec::<gix::ObjectId>::new(),
        )
        .unwrap();

        let err =
            checkout_ref_to_worktree(dir.path(), "refs/remotes/netground/file_test").unwrap_err();
        assert!(
            matches!(err, VcsError::InvalidPath(_)),
            "expected InvalidPath for symlink target file, got {err:?}"
        );
        assert_eq!(std::fs::read(&outside_target).unwrap(), b"original-outside");
    } else {
        eprintln!("SKIPPED file symlink sub-check: OS denied unprivileged symlink creation");
    }
}

#[test]
fn import_rejects_incomplete_object_graph_without_mutating_repo() {
    let dir_a = TempDir::new().unwrap();
    let repo_a = init_repo(dir_a.path());
    let c1 = commit_files(
        &repo_a,
        "refs/heads/main",
        &[("file.txt", b"hello-closure")],
        "c1",
        None,
    );
    let c2 = commit_files(
        &repo_a,
        "refs/heads/main",
        &[("file.txt", b"hello-closure-2")],
        "c2",
        Some(c1),
    );

    // Case 1: Bundle contains commit c1 without its tree or blob.
    let c1_obj = repo_a.find_object(c1).unwrap();
    let missing_tree_bundle = encode_test_bundle(&[(c1, c1_obj.kind, c1_obj.data.clone())]);
    let refs_c1 = BTreeMap::from([("refs/heads/main".to_string(), c1.to_hex().to_string())]);

    let dir_b = TempDir::new().unwrap();
    let err = import_git_objects_bundle(dir_b.path(), &missing_tree_bundle, &refs_c1).unwrap_err();
    assert!(
        matches!(err, VcsError::InvalidBundle(_)),
        "expected InvalidBundle for missing tree, got {err:?}"
    );
    let repo_b = gix::open(dir_b.path()).unwrap();
    assert!(repo_b
        .try_find_reference("refs/remotes/netground/main")
        .unwrap()
        .is_none());
    assert!(!repo_b.has_object(c1));

    // Case 2: Bundle contains c2 + t2 + b2, but omits parent commit c1.
    let c2_obj = repo_a.find_object(c2).unwrap();
    let t2_id = repo_a.find_commit(c2).unwrap().tree_id().unwrap().detach();
    let t2_obj = repo_a.find_object(t2_id).unwrap();
    let b2_id = repo_a
        .find_tree(t2_id)
        .unwrap()
        .find_entry("file.txt")
        .unwrap()
        .id()
        .detach();
    let b2_obj = repo_a.find_object(b2_id).unwrap();
    let missing_parent_bundle = encode_test_bundle(&[
        (c2, c2_obj.kind, c2_obj.data.clone()),
        (t2_id, t2_obj.kind, t2_obj.data.clone()),
        (b2_id, b2_obj.kind, b2_obj.data.clone()),
    ]);
    let refs_c2 = BTreeMap::from([("refs/heads/main".to_string(), c2.to_hex().to_string())]);

    let dir_c = TempDir::new().unwrap();
    let err =
        import_git_objects_bundle(dir_c.path(), &missing_parent_bundle, &refs_c2).unwrap_err();
    assert!(
        matches!(err, VcsError::InvalidBundle(_)),
        "expected InvalidBundle for missing parent, got {err:?}"
    );
    let repo_c = gix::open(dir_c.path()).unwrap();
    assert!(repo_c
        .try_find_reference("refs/remotes/netground/main")
        .unwrap()
        .is_none());
    assert!(!repo_c.has_object(c2));
    assert!(!repo_c.has_object(t2_id));
    assert!(!repo_c.has_object(b2_id));
}

#[test]
fn checkout_rejects_excessively_nested_tree_without_stack_overflow() {
    let dir = TempDir::new().unwrap();
    let repo = init_repo(dir.path());
    let mut current_tree = repo.write_blob(b"leaf").unwrap().detach();
    let mut is_first = true;

    for _ in 0..260 {
        let mut raw_tree = Vec::new();
        if is_first {
            raw_tree.extend_from_slice(b"100644 leaf.txt\0");
            is_first = false;
        } else {
            raw_tree.extend_from_slice(b"40000 d\0");
        }
        raw_tree.extend_from_slice(current_tree.as_bytes());
        let tree_id =
            gix::objs::compute_hash(repo.object_hash(), gix::objs::Kind::Tree, &raw_tree).unwrap();
        repo.objects
            .write_buf_with_known_id(gix::objs::Kind::Tree, &raw_tree, tree_id)
            .unwrap();
        current_tree = tree_id;
    }

    let sig = test_sig();
    let mut time_buf = Default::default();
    let sig_ref = sig.to_ref(&mut time_buf);
    repo.commit_as(
        sig_ref,
        sig_ref,
        "refs/remotes/netground/deep",
        "deep tree",
        current_tree,
        Vec::<gix::ObjectId>::new(),
    )
    .unwrap();

    let err = checkout_ref_to_worktree(dir.path(), "refs/remotes/netground/deep").unwrap_err();
    assert!(
        matches!(err, VcsError::InvalidPath(ref msg) if msg.contains("depth")),
        "expected InvalidPath depth error, got {err:?}"
    );
}
