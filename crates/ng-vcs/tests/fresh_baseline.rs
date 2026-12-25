use std::path::Path;

use gix::objs::tree::EntryKind;
use ng_vcs::{
    checkout_ref_to_worktree, commit_is_ancestor, export_fresh_baseline_bundle,
    import_git_objects_bundle, list_commit_history, read_head_branch_ref, VcsError,
};
use tempfile::TempDir;

fn init_repo(path: &Path) -> gix::Repository {
    gix::init(path).expect("init git repo")
}

fn commit_tree_snapshot(
    repo: &gix::Repository,
    branch_ref: &str,
    files: &[(&str, &[u8])],
    author_name: &str,
    author_email: &str,
    message: &str,
    parent: Option<gix::ObjectId>,
) -> gix::ObjectId {
    let mut editor = repo.empty_tree().edit().unwrap();
    for (path, content) in files {
        let blob_id = repo.write_blob(content).unwrap().detach();
        editor.upsert(*path, EntryKind::Blob, blob_id).unwrap();
    }
    let tree_id = editor.write().unwrap().detach();
    let sig = gix::actor::Signature {
        name: author_name.into(),
        email: author_email.into(),
        time: gix::date::Time {
            seconds: 1_766_580_000,
            offset: 0,
        },
    };
    let mut tbuf = Default::default();
    let sig_ref = sig.to_ref(&mut tbuf);
    let parents: Vec<gix::ObjectId> = parent.into_iter().collect();
    repo.commit_as(sig_ref, sig_ref, branch_ref, message, tree_id, parents)
        .unwrap()
        .detach()
}

fn assert_no_needle(haystack: &[u8], needle: &[u8], label: &str) {
    assert!(
        !haystack.windows(needle.len()).any(|w| w == needle),
        "{label} leaked {:?}",
        String::from_utf8_lossy(needle)
    );
}

#[test]
fn export_fresh_baseline_bundle_unborn_repo_returns_empty() {
    let dir = TempDir::new().unwrap();
    let _repo = init_repo(dir.path());

    let (bundle, refs_map, exported_oids) =
        export_fresh_baseline_bundle(dir.path(), "refs/heads/main", "Fresh baseline snapshot")
            .unwrap();

    assert!(bundle.is_empty());
    assert!(refs_map.is_empty());
    assert!(exported_oids.is_empty());
}

#[test]
fn export_fresh_baseline_bundle_creates_parentless_orphan_without_mutating_local_repo() {
    let src = TempDir::new().unwrap();
    let dst = TempDir::new().unwrap();
    let repo = init_repo(src.path());

    let c1 = commit_tree_snapshot(
        &repo,
        "refs/heads/main",
        &[
            ("secret.txt", b"TOP_SECRET_V1"),
            ("src/lib.rs", b"pub fn a() -> u8 { 1 }\n"),
        ],
        "Alice Private",
        "alice.private@corp.invalid",
        "SECRET_COMMIT_1",
        None,
    );
    let sig = gix::actor::Signature {
        name: "Alice Private".into(),
        email: "alice.private@corp.invalid".into(),
        time: gix::date::Time {
            seconds: 1_766_580_000,
            offset: 0,
        },
    };
    let mut tbuf = Default::default();
    let sig_ref = sig.to_ref(&mut tbuf);
    repo.edit_references_as(
        [
            gix::refs::transaction::RefEdit::update(
                gix::refs::FullName::try_from("refs/tags/v0-old").unwrap(),
                c1,
                gix::refs::transaction::PreviousValue::Any,
                "old tag",
            ),
            gix::refs::transaction::RefEdit::update(
                gix::refs::FullName::try_from("refs/heads/legacy").unwrap(),
                c1,
                gix::refs::transaction::PreviousValue::Any,
                "legacy branch",
            ),
        ],
        Some(sig_ref),
    )
    .unwrap();
    let c2 = commit_tree_snapshot(
        &repo,
        "refs/heads/main",
        &[
            ("secret.txt", b"TOP_SECRET_V1"),
            ("src/lib.rs", b"pub fn a() -> u8 { 2 }\n"),
        ],
        "Alice Private",
        "alice.private@corp.invalid",
        "SECRET_COMMIT_2",
        Some(c1),
    );
    let c3 = commit_tree_snapshot(
        &repo,
        "refs/heads/main",
        &[("src/lib.rs", b"pub fn a() -> u8 { 3 }\n")],
        "Alice Private",
        "alice.private@corp.invalid",
        "SECRET_COMMIT_3",
        Some(c2),
    );
    std::fs::write(src.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

    let (bundle, refs_map, exported_oids) =
        export_fresh_baseline_bundle(src.path(), "refs/heads/main", "Fresh baseline snapshot")
            .unwrap();
    assert!(!bundle.is_empty());
    assert_eq!(refs_map.len(), 1);
    let orphan_oid_hex = refs_map.get("refs/heads/main").expect("main ref").clone();
    assert!(exported_oids.contains(&orphan_oid_hex));
    assert_ne!(orphan_oid_hex, c3.to_hex().to_string());
    assert!(!exported_oids.contains(&c1.to_hex().to_string()));
    assert!(!exported_oids.contains(&c2.to_hex().to_string()));
    assert!(!exported_oids.contains(&c3.to_hex().to_string()));

    // Deterministic across repeated exports on identical tree.
    let (bundle2, refs_map2, exported_oids2) =
        export_fresh_baseline_bundle(src.path(), "refs/heads/main", "Fresh baseline snapshot")
            .unwrap();
    assert_eq!(bundle, bundle2);
    assert_eq!(refs_map, refs_map2);
    assert_eq!(exported_oids, exported_oids2);

    // No secret strings, commit messages, author emails, or old commit OIDs inside bundle.
    for needle in [
        b"TOP_SECRET_V1".as_slice(),
        b"SECRET_COMMIT_1",
        b"SECRET_COMMIT_2",
        b"SECRET_COMMIT_3",
        b"alice.private@corp.invalid",
        c1.to_hex().to_string().as_bytes(),
        c2.to_hex().to_string().as_bytes(),
        c3.to_hex().to_string().as_bytes(),
        c1.as_bytes(),
        c2.as_bytes(),
        c3.as_bytes(),
    ] {
        assert_no_needle(&bundle, needle, "fresh baseline bundle");
    }

    // Source repo must remain completely unmutated (orphan commit not even written to source ODB).
    let orphan_oid = gix::ObjectId::from_hex(orphan_oid_hex.as_bytes()).unwrap();
    assert!(!repo.has_object(orphan_oid));
    assert_eq!(list_commit_history(src.path(), None, 10).unwrap().len(), 3);
    assert!(repo
        .try_find_reference("refs/tags/v0-old")
        .unwrap()
        .is_some());
    assert!(repo
        .try_find_reference("refs/heads/legacy")
        .unwrap()
        .is_some());

    // Importing into a fresh repo yields exactly 1 parentless commit with accurate tree snapshot.
    import_git_objects_bundle(dst.path(), &bundle, &refs_map).unwrap();
    std::fs::write(dst.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
    checkout_ref_to_worktree(dst.path(), "refs/remotes/netground/main").unwrap();
    assert_eq!(
        std::fs::read_to_string(dst.path().join("src/lib.rs")).unwrap(),
        "pub fn a() -> u8 { 3 }\n"
    );
    assert!(!dst.path().join("secret.txt").exists());
    let dst_history = list_commit_history(dst.path(), None, 10).unwrap();
    assert_eq!(dst_history.len(), 1);
    assert_eq!(dst_history[0].oid, orphan_oid_hex);
    assert!(dst_history[0].parents.is_empty());
    assert_eq!(dst_history[0].author_name, "Netground Baseline");
    assert_eq!(dst_history[0].author_email, "baseline@netground.local");
    assert_eq!(dst_history[0].message_summary, "Fresh baseline snapshot");
}

#[test]
fn export_fresh_baseline_bundle_handles_detached_head_unborn_head_and_empty_tree() {
    // 1. Detached HEAD pointing at a commit with an empty tree.
    let detached = TempDir::new().unwrap();
    let repo = init_repo(detached.path());
    let empty_oid = commit_tree_snapshot(
        &repo,
        "refs/heads/main",
        &[],
        "Dev",
        "dev@local",
        "empty commit",
        None,
    );
    std::fs::write(
        detached.path().join(".git/HEAD"),
        format!("{}\n", empty_oid.to_hex()),
    )
    .unwrap();
    let (bundle, refs_map, oids) = export_fresh_baseline_bundle(
        detached.path(),
        "refs/heads/main",
        "Fresh baseline snapshot",
    )
    .unwrap();
    assert!(!bundle.is_empty());
    assert_eq!(refs_map.len(), 1);
    assert_eq!(oids.len(), 1); // Only the orphan commit; empty tree is implicit.
    let dst = TempDir::new().unwrap();
    import_git_objects_bundle(dst.path(), &bundle, &refs_map).unwrap();
    let hist = list_commit_history(dst.path(), Some("refs/remotes/netground/main"), 10).unwrap();
    assert_eq!(hist.len(), 1);
    assert!(hist[0].parents.is_empty());

    // 2. Unborn HEAD pointing to refs/heads/master while commit lives on refs/heads/main.
    let unborn = TempDir::new().unwrap();
    let repo2 = init_repo(unborn.path());
    let _c = commit_tree_snapshot(
        &repo2,
        "refs/heads/main",
        &[("hello.txt", b"world")],
        "Dev",
        "dev@local",
        "initial",
        None,
    );
    std::fs::write(unborn.path().join(".git/HEAD"), "ref: refs/heads/master\n").unwrap();
    let (bundle2, refs_map2, oids2) =
        export_fresh_baseline_bundle(unborn.path(), "refs/heads/main", "Fresh baseline snapshot")
            .unwrap();
    assert!(!bundle2.is_empty());
    assert!(refs_map2.contains_key("refs/heads/main"));
    assert!(oids2.len() >= 3); // orphan commit + tree + blob
}

#[test]
fn export_fresh_baseline_bundle_rejects_invalid_branch_ref() {
    let dir = TempDir::new().unwrap();
    let _repo = init_repo(dir.path());
    for bad in ["", "refs/tags/v1", "refs/heads/../evil", "refs/heads/a\\b"] {
        let err =
            export_fresh_baseline_bundle(dir.path(), bad, "Fresh baseline snapshot").unwrap_err();
        assert!(
            matches!(err, VcsError::InvalidRefName(_)),
            "expected InvalidRefName for {bad:?}, got {err:?}"
        );
    }
}

#[test]
fn commit_is_ancestor_distinguishes_ancestors_unrelated_and_missing() {
    let dir = TempDir::new().unwrap();
    let repo = init_repo(dir.path());
    let c1 = commit_tree_snapshot(
        &repo,
        "refs/heads/main",
        &[("f.txt", b"1")],
        "Dev",
        "dev@local",
        "c1",
        None,
    );
    let c2 = commit_tree_snapshot(
        &repo,
        "refs/heads/main",
        &[("f.txt", b"2")],
        "Dev",
        "dev@local",
        "c2",
        Some(c1),
    );
    let unrelated = commit_tree_snapshot(
        &repo,
        "refs/heads/other",
        &[("g.txt", b"u")],
        "Dev",
        "dev@local",
        "unrelated",
        None,
    );

    assert!(commit_is_ancestor(dir.path(), &c1.to_hex().to_string(), "refs/heads/main").unwrap());
    assert!(commit_is_ancestor(dir.path(), &c2.to_hex().to_string(), "refs/heads/main").unwrap());
    assert!(!commit_is_ancestor(dir.path(), &c2.to_hex().to_string(), "refs/heads/other").unwrap());
    assert!(!commit_is_ancestor(
        dir.path(),
        &unrelated.to_hex().to_string(),
        "refs/heads/main"
    )
    .unwrap());
    assert!(!commit_is_ancestor(dir.path(), &"a".repeat(40), "refs/heads/main").unwrap());
    assert!(
        !commit_is_ancestor(dir.path(), &c1.to_hex().to_string(), "refs/heads/missing").unwrap()
    );
    assert!(!commit_is_ancestor(dir.path(), "not-hex", "refs/heads/main").unwrap());
}

#[test]
fn export_fresh_baseline_bundle_rejects_excessively_nested_tree() {
    let dir = TempDir::new().unwrap();
    let repo = init_repo(dir.path());
    let mut cur_oid = repo.write_blob(b"leaf").unwrap().detach();
    let mut cur_kind = EntryKind::Blob;

    // Build a 258-level nested tree directly in the ODB (exceeds MAX_TREE_DEPTH = 256).
    for level in 0..258 {
        let mut editor = repo.empty_tree().edit().unwrap();
        let name = if level == 0 { "leaf.txt" } else { "d" };
        editor.upsert(name, cur_kind, cur_oid).unwrap();
        cur_oid = editor.write().unwrap().detach();
        cur_kind = EntryKind::Tree;
    }

    let sig = gix::actor::Signature {
        name: "Dev".into(),
        email: "dev@local".into(),
        time: gix::date::Time {
            seconds: 1_766_580_000,
            offset: 0,
        },
    };
    let mut tbuf = Default::default();
    let sig_ref = sig.to_ref(&mut tbuf);
    repo.commit_as(
        sig_ref,
        sig_ref,
        "refs/heads/main",
        "too deep",
        cur_oid,
        std::iter::empty::<gix::ObjectId>(),
    )
    .unwrap();
    std::fs::write(dir.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

    let err =
        export_fresh_baseline_bundle(dir.path(), "refs/heads/main", "Fresh baseline snapshot")
            .unwrap_err();
    assert!(
        matches!(err, VcsError::InvalidPath(ref msg) if msg.contains("depth")),
        "expected depth InvalidPath error, got {err:?}"
    );
}

#[test]
fn read_head_branch_ref_handles_attached_detached_and_unborn() {
    let dir = TempDir::new().unwrap();
    let repo = init_repo(dir.path());
    // Unborn HEAD -> None.
    assert_eq!(read_head_branch_ref(dir.path()).unwrap(), None);

    let c1 = commit_tree_snapshot(
        &repo,
        "refs/heads/dev",
        &[("a.txt", b"1")],
        "Dev",
        "dev@local",
        "c1",
        None,
    );
    // Attached to refs/heads/dev -> Some("refs/heads/dev").
    std::fs::write(dir.path().join(".git/HEAD"), "ref: refs/heads/dev\n").unwrap();
    assert_eq!(
        read_head_branch_ref(dir.path()).unwrap(),
        Some("refs/heads/dev".to_owned())
    );

    // Detached HEAD -> None.
    std::fs::write(dir.path().join(".git/HEAD"), format!("{}\n", c1.to_hex())).unwrap();
    assert_eq!(read_head_branch_ref(dir.path()).unwrap(), None);
}
