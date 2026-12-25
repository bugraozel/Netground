use std::path::Path;

use gix::objs::tree::EntryKind;
use ng_vcs::{checkout_ref_safely, restore_worktree_to_commit, SafeCheckoutOptions, VcsError};
use tempfile::TempDir;

fn test_sig() -> gix::actor::Signature {
    gix::actor::Signature {
        name: "Dev".into(),
        email: "dev@example.invalid".into(),
        time: gix::date::Time {
            seconds: 1_766_580_000,
            offset: 0,
        },
    }
}

fn init_repo(dir: &Path) -> gix::Repository {
    let repo = gix::init(dir).unwrap();
    let git_dir = dir.join(".git");
    std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/main\n").unwrap();
    repo
}

fn write_worktree_file(dir: &Path, rel: &str, content: &[u8]) {
    let full = dir.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(full, content).unwrap();
}

fn commit_snapshot(
    repo: &gix::Repository,
    ref_name: &str,
    files: &[(&str, &[u8])],
    message: &str,
    parents: &[gix::ObjectId],
    sync_worktree: bool,
) -> gix::ObjectId {
    let mut editor = repo.empty_tree().edit().unwrap();
    for (rel, content) in files {
        let blob_id = repo.write_blob(content).unwrap().detach();
        editor.upsert(*rel, EntryKind::Blob, blob_id).unwrap();
    }
    let tree_id = editor.write().unwrap().detach();
    let sig = test_sig();
    let mut time_buf = Default::default();
    let sig_ref = sig.to_ref(&mut time_buf);
    let commit_id = repo
        .commit_as(
            sig_ref,
            sig_ref,
            ref_name,
            message,
            tree_id,
            parents.to_vec(),
        )
        .unwrap()
        .detach();

    if sync_worktree {
        let workdir = repo.workdir().unwrap();
        for (rel, content) in files {
            write_worktree_file(workdir, rel, content);
        }
    }
    commit_id
}

fn head_oid(repo_path: &Path) -> gix::ObjectId {
    let repo = gix::open(repo_path).unwrap();
    repo.head_id().unwrap().detach()
}

#[test]
fn clean_fast_forward_checkout_updates_adds_removes_files_and_advances_head() {
    let dir = TempDir::new().unwrap();
    let repo = init_repo(dir.path());

    let c1 = commit_snapshot(
        &repo,
        "refs/heads/main",
        &[
            ("keep.txt", b"unchanged"),
            ("update.txt", b"v1"),
            ("nested/obsolete.txt", b"bye"),
        ],
        "c1",
        &[],
        true,
    );
    let c2 = commit_snapshot(
        &repo,
        "refs/remotes/netground/main",
        &[
            ("keep.txt", b"unchanged"),
            ("update.txt", b"v2"),
            ("added/new.txt", b"hello"),
        ],
        "c2",
        &[c1],
        false,
    );

    let outcome = checkout_ref_safely(
        dir.path(),
        "refs/remotes/netground/main",
        SafeCheckoutOptions {
            require_fast_forward: true,
            allow_unborn_head: false,
        },
    )
    .expect("clean fast-forward checkout should succeed");

    assert_eq!(outcome.previous_head, Some(c1.to_hex().to_string()));
    assert_eq!(outcome.new_head, c2.to_hex().to_string());
    assert_eq!(outcome.updated_files, 2);
    assert_eq!(outcome.removed_files, 1);
    assert_eq!(head_oid(dir.path()), c2);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("keep.txt")).unwrap(),
        "unchanged"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("update.txt")).unwrap(),
        "v2"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("added/new.txt")).unwrap(),
        "hello"
    );
    assert!(!dir.path().join("nested/obsolete.txt").exists());
    assert!(!dir.path().join("nested").exists());
}

#[test]
fn modified_local_tracked_file_blocks_checkout_and_preserves_contents() {
    let dir = TempDir::new().unwrap();
    let repo = init_repo(dir.path());

    let c1 = commit_snapshot(
        &repo,
        "refs/heads/main",
        &[("a.txt", b"v1"), ("b.txt", b"v1")],
        "c1",
        &[],
        true,
    );
    commit_snapshot(
        &repo,
        "refs/remotes/netground/main",
        &[("a.txt", b"v2"), ("b.txt", b"v2"), ("c.txt", b"v2")],
        "c2",
        &[c1],
        false,
    );

    write_worktree_file(dir.path(), "a.txt", b"local-unsaved-edit");

    let err = checkout_ref_safely(
        dir.path(),
        "refs/remotes/netground/main",
        SafeCheckoutOptions {
            require_fast_forward: true,
            allow_unborn_head: false,
        },
    )
    .unwrap_err();

    match err {
        VcsError::DirtyWorktree { paths } => {
            assert_eq!(paths, vec!["a.txt".to_string()]);
        }
        other => panic!("expected DirtyWorktree, got {other:?}"),
    }
    assert_eq!(head_oid(dir.path()), c1);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("a.txt")).unwrap(),
        "local-unsaved-edit"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("b.txt")).unwrap(),
        "v1"
    );
    assert!(!dir.path().join("c.txt").exists());
}

#[test]
fn deleted_local_tracked_file_blocks_checkout_and_leaves_worktree_untouched() {
    let dir = TempDir::new().unwrap();
    let repo = init_repo(dir.path());

    let c1 = commit_snapshot(
        &repo,
        "refs/heads/main",
        &[("a.txt", b"v1"), ("b.txt", b"v1")],
        "c1",
        &[],
        true,
    );
    commit_snapshot(
        &repo,
        "refs/remotes/netground/main",
        &[("a.txt", b"v2"), ("b.txt", b"v2"), ("new.txt", b"v2")],
        "c2",
        &[c1],
        false,
    );

    std::fs::remove_file(dir.path().join("b.txt")).unwrap();

    let err = checkout_ref_safely(
        dir.path(),
        "refs/remotes/netground/main",
        SafeCheckoutOptions {
            require_fast_forward: true,
            allow_unborn_head: false,
        },
    )
    .unwrap_err();

    match err {
        VcsError::DirtyWorktree { paths } => {
            assert_eq!(paths, vec!["b.txt".to_string()]);
        }
        other => panic!("expected DirtyWorktree, got {other:?}"),
    }
    assert_eq!(head_oid(dir.path()), c1);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("a.txt")).unwrap(),
        "v1"
    );
    assert!(!dir.path().join("b.txt").exists());
    assert!(!dir.path().join("new.txt").exists());
}

#[test]
fn untracked_file_colliding_with_incoming_path_blocks_checkout() {
    let dir = TempDir::new().unwrap();
    let repo = init_repo(dir.path());

    let c1 = commit_snapshot(
        &repo,
        "refs/heads/main",
        &[("a.txt", b"v1")],
        "c1",
        &[],
        true,
    );
    commit_snapshot(
        &repo,
        "refs/remotes/netground/main",
        &[("a.txt", b"v2"), ("incoming.txt", b"remote-data")],
        "c2",
        &[c1],
        false,
    );

    write_worktree_file(dir.path(), "incoming.txt", b"important-untracked-local");

    let err = checkout_ref_safely(
        dir.path(),
        "refs/remotes/netground/main",
        SafeCheckoutOptions {
            require_fast_forward: true,
            allow_unborn_head: false,
        },
    )
    .unwrap_err();

    match err {
        VcsError::UntrackedCollision { paths } => {
            assert_eq!(paths, vec!["incoming.txt".to_string()]);
        }
        other => panic!("expected UntrackedCollision, got {other:?}"),
    }
    assert_eq!(head_oid(dir.path()), c1);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("a.txt")).unwrap(),
        "v1"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("incoming.txt")).unwrap(),
        "important-untracked-local"
    );
}

#[test]
fn divergent_local_commit_refuses_non_fast_forward_and_keeps_head_and_files() {
    let dir = TempDir::new().unwrap();
    let repo = init_repo(dir.path());

    let base = commit_snapshot(
        &repo,
        "refs/heads/main",
        &[("shared.txt", b"base")],
        "base",
        &[],
        true,
    );
    let local_head = commit_snapshot(
        &repo,
        "refs/heads/main",
        &[("shared.txt", b"local-branch"), ("local_only.txt", b"mine")],
        "local commit",
        &[base],
        true,
    );
    let remote_head = commit_snapshot(
        &repo,
        "refs/remotes/netground/main",
        &[
            ("shared.txt", b"remote-branch"),
            ("remote_only.txt", b"theirs"),
        ],
        "remote commit",
        &[base],
        false,
    );

    let err = checkout_ref_safely(
        dir.path(),
        "refs/remotes/netground/main",
        SafeCheckoutOptions {
            require_fast_forward: true,
            allow_unborn_head: false,
        },
    )
    .unwrap_err();

    match err {
        VcsError::NonFastForward {
            local_head: got_local,
            remote_head: got_remote,
        } => {
            assert_eq!(got_local, local_head.to_hex().to_string());
            assert_eq!(got_remote, remote_head.to_hex().to_string());
        }
        other => panic!("expected NonFastForward, got {other:?}"),
    }
    assert_eq!(head_oid(dir.path()), local_head);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("shared.txt")).unwrap(),
        "local-branch"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("local_only.txt")).unwrap(),
        "mine"
    );
    assert!(!dir.path().join("remote_only.txt").exists());
}

#[test]
fn mid_checkout_failure_rolls_back_earlier_writes_and_keeps_head_intact() {
    let dir = TempDir::new().unwrap();
    let repo = init_repo(dir.path());

    let c1 = commit_snapshot(
        &repo,
        "refs/heads/main",
        &[
            ("01_first.txt", b"original-v1"),
            ("02_remove.txt", b"keep-me"),
        ],
        "c1",
        &[],
        true,
    );
    commit_snapshot(
        &repo,
        "refs/remotes/netground/main",
        &[
            ("01_first.txt", b"updated-v2"),
            ("02_added.txt", b"new-v2"),
            ("03_collide", b"file-where-empty-dir-exists"),
        ],
        "c2",
        &[c1],
        false,
    );

    // Empty directory collides with incoming file "03_collide" only during Step D write.
    std::fs::create_dir(dir.path().join("03_collide")).unwrap();

    let err = checkout_ref_safely(
        dir.path(),
        "refs/remotes/netground/main",
        SafeCheckoutOptions {
            require_fast_forward: true,
            allow_unborn_head: false,
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, VcsError::Io(_) | VcsError::Git(_)),
        "expected I/O failure on directory collision, got {err:?}"
    );

    assert_eq!(head_oid(dir.path()), c1);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("01_first.txt")).unwrap(),
        "original-v1"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("02_remove.txt")).unwrap(),
        "keep-me"
    );
    assert!(!dir.path().join("02_added.txt").exists());
    assert!(dir.path().join("03_collide").is_dir());
    assert!(!dir.path().join(".netground").exists());
}

#[test]
fn restore_worktree_to_commit_snapshots_dirty_edits_to_undo_ref_and_restores_cleanly() {
    let dir = TempDir::new().unwrap();
    let repo = init_repo(dir.path());

    let c1 = commit_snapshot(
        &repo,
        "refs/heads/main",
        &[
            ("app.rs", b"fn ok() {}\n"),
            ("config.toml", b"safe = true\n"),
        ],
        "verified baseline",
        &[],
        true,
    );
    let c2 = commit_snapshot(
        &repo,
        "refs/heads/main",
        &[
            ("app.rs", b"fn ok() { /* step 2 */ }\n"),
            ("config.toml", b"safe = true\n"),
            ("extra_from_c2.rs", b"// added in c2\n"),
        ],
        "second commit",
        &[c1],
        true,
    );

    // Simulate broken AI edits (modified tracked file, deleted tracked file, new untracked file).
    write_worktree_file(dir.path(), "app.rs", b"fn broken() { panic!() }\n");
    std::fs::remove_file(dir.path().join("config.toml")).unwrap();
    write_worktree_file(dir.path(), "ai_garbage.rs", b"// unwanted\n");

    let outcome = restore_worktree_to_commit(dir.path(), &c1.to_hex().to_string(), true)
        .expect("restore_worktree_to_commit should succeed");

    assert_eq!(outcome.previous_head, Some(c2.to_hex().to_string()));
    assert_eq!(outcome.new_head, c1.to_hex().to_string());
    assert_eq!(head_oid(dir.path()), c1);
    assert_eq!(
        std::fs::read_to_string(dir.path().join("app.rs")).unwrap(),
        "fn ok() {}\n"
    );
    assert_eq!(
        std::fs::read_to_string(dir.path().join("config.toml")).unwrap(),
        "safe = true\n"
    );
    assert!(!dir.path().join("extra_from_c2.rs").exists());
    assert!(!dir.path().join("ai_garbage.rs").exists());

    // Confirm dirty state was preserved under refs/netground/undo/<timestamp>.
    let reopened = gix::open(dir.path()).unwrap();
    let refs = reopened.references().unwrap();
    let undo_refs: Vec<_> = refs
        .prefixed("refs/netground/undo/")
        .unwrap()
        .map(|r| r.unwrap().detach())
        .collect();
    assert_eq!(undo_refs.len(), 1, "expected exactly one undo safety ref");
    let undo_ref = &undo_refs[0];
    let suffix = undo_ref
        .name
        .as_bstr()
        .to_string()
        .strip_prefix("refs/netground/undo/")
        .unwrap()
        .to_owned();
    assert!(
        !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()),
        "expected numeric timestamp suffix, got {suffix:?}"
    );
    let undo_commit = reopened.find_commit(undo_ref.target.id()).unwrap();
    let undo_tree = undo_commit.tree().unwrap();
    let saved_app = undo_tree.lookup_entry_by_path("app.rs").unwrap().unwrap();
    assert_eq!(
        reopened.find_blob(saved_app.oid()).unwrap().data,
        b"fn broken() { panic!() }\n"
    );
    let saved_garbage = undo_tree
        .lookup_entry_by_path("ai_garbage.rs")
        .unwrap()
        .unwrap();
    assert_eq!(
        reopened.find_blob(saved_garbage.oid()).unwrap().data,
        b"// unwanted\n"
    );
    assert!(undo_tree
        .lookup_entry_by_path("config.toml")
        .unwrap()
        .is_none());
}

fn dir_entry_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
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

#[cfg(unix)]
fn try_create_dir_symlink(link: &Path, target: &Path) -> bool {
    std::os::unix::fs::symlink(target, link).is_ok()
}

#[test]
fn case_only_rename_preserves_target_file_in_checkout_and_restore() {
    let dir = TempDir::new().unwrap();
    let repo = init_repo(dir.path());

    let c1 = commit_snapshot(
        &repo,
        "refs/heads/main",
        &[("README.md", b"hello")],
        "c1 uppercase",
        &[],
        true,
    );
    let c2 = commit_snapshot(
        &repo,
        "refs/remotes/netground/main",
        &[("readme.md", b"hello")],
        "c2 lowercase rename",
        &[c1],
        false,
    );

    // 1. checkout_ref_safely handles case-only rename with identical bytes cleanly.
    checkout_ref_safely(
        dir.path(),
        "refs/remotes/netground/main",
        SafeCheckoutOptions {
            require_fast_forward: true,
            allow_unborn_head: false,
        },
    )
    .expect("case-only rename checkout should succeed");

    let entries = dir_entry_names(dir.path());
    assert!(
        entries.contains(&"readme.md".to_string()),
        "expected exact 'readme.md' entry, got {entries:?}"
    );
    assert_eq!(
        std::fs::read(dir.path().join("readme.md")).unwrap(),
        b"hello"
    );
    assert_eq!(head_oid(dir.path()), c2);

    // 2. restore_worktree_to_commit(..., false) restores uppercase README.md cleanly.
    restore_worktree_to_commit(dir.path(), &c1.to_hex().to_string(), false)
        .expect("restore without backup should succeed on case-only rename");
    let entries = dir_entry_names(dir.path());
    assert!(
        entries.contains(&"README.md".to_string()),
        "expected exact 'README.md' entry after restore(false), got {entries:?}"
    );
    assert_eq!(
        std::fs::read(dir.path().join("README.md")).unwrap(),
        b"hello"
    );

    // 3. restore_worktree_to_commit(..., true) handles case-only rename cleanly.
    restore_worktree_to_commit(dir.path(), &c2.to_hex().to_string(), true)
        .expect("restore with backup should succeed on case-only rename");
    let entries = dir_entry_names(dir.path());
    assert!(
        entries.contains(&"readme.md".to_string()),
        "expected exact 'readme.md' entry after restore(true), got {entries:?}"
    );
    assert_eq!(
        std::fs::read(dir.path().join("readme.md")).unwrap(),
        b"hello"
    );

    // 4. Case-variant untracked file with identical bytes when restoring c1 with backup.
    std::fs::remove_file(dir.path().join("readme.md")).unwrap();
    write_worktree_file(dir.path(), "README.md", b"hello");
    restore_worktree_to_commit(dir.path(), &c2.to_hex().to_string(), true)
        .expect("restore with backup should preserve target over case-variant untracked file");
    let entries = dir_entry_names(dir.path());
    assert!(
        entries.contains(&"readme.md".to_string()),
        "expected exact 'readme.md' entry after untracked case-variant restore, got {entries:?}"
    );
    assert_eq!(
        std::fs::read(dir.path().join("readme.md")).unwrap(),
        b"hello"
    );
}

#[test]
fn mid_checkout_rollback_restores_exact_original_case_on_case_only_rename() {
    let dir = TempDir::new().unwrap();
    let repo = init_repo(dir.path());

    let c1 = commit_snapshot(
        &repo,
        "refs/heads/main",
        &[("Foo.txt", b"original-case-bytes")],
        "c1",
        &[],
        true,
    );
    commit_snapshot(
        &repo,
        "refs/remotes/netground/main",
        &[
            ("foo.txt", b"renamed-bytes"),
            ("z_collide", b"collides-with-empty-dir"),
        ],
        "c2",
        &[c1],
        false,
    );
    std::fs::create_dir(dir.path().join("z_collide")).unwrap();

    let err = checkout_ref_safely(
        dir.path(),
        "refs/remotes/netground/main",
        SafeCheckoutOptions {
            require_fast_forward: true,
            allow_unborn_head: false,
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, VcsError::Io(_) | VcsError::Git(_)),
        "expected I/O failure on directory collision, got {err:?}"
    );

    let entries = dir_entry_names(dir.path());
    assert!(
        entries.contains(&"Foo.txt".to_string()),
        "expected exact original 'Foo.txt' casing after rollback, got {entries:?}"
    );
    assert!(
        !entries.contains(&"foo.txt".to_string()),
        "renamed 'foo.txt' must not linger after rollback: {entries:?}"
    );
    assert_eq!(
        std::fs::read(dir.path().join("Foo.txt")).unwrap(),
        b"original-case-bytes"
    );
    assert_eq!(head_oid(dir.path()), c1);
    assert!(dir.path().join("z_collide").is_dir());
}

#[test]
fn rollback_journal_rejects_non_dir_and_symlink_or_junction_netground_paths() {
    // 1. .netground as a regular file.
    {
        let dir = TempDir::new().unwrap();
        let repo = init_repo(dir.path());
        let c1 = commit_snapshot(
            &repo,
            "refs/heads/main",
            &[("a.txt", b"v1")],
            "c1",
            &[],
            true,
        );
        commit_snapshot(
            &repo,
            "refs/remotes/netground/main",
            &[("a.txt", b"v2")],
            "c2",
            &[c1],
            false,
        );
        std::fs::write(dir.path().join(".netground"), b"not-a-dir").unwrap();

        let err = checkout_ref_safely(
            dir.path(),
            "refs/remotes/netground/main",
            SafeCheckoutOptions {
                require_fast_forward: true,
                allow_unborn_head: false,
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, VcsError::InvalidPath(_)),
            "expected InvalidPath for non-dir .netground, got {err:?}"
        );
        assert_eq!(
            std::fs::read(dir.path().join(".netground")).unwrap(),
            b"not-a-dir"
        );
        assert_eq!(std::fs::read(dir.path().join("a.txt")).unwrap(), b"v1");
        assert_eq!(head_oid(dir.path()), c1);
    }

    // 2. .netground/checkout-rollback as a regular file.
    {
        let dir = TempDir::new().unwrap();
        let repo = init_repo(dir.path());
        let c1 = commit_snapshot(
            &repo,
            "refs/heads/main",
            &[("a.txt", b"v1")],
            "c1",
            &[],
            true,
        );
        commit_snapshot(
            &repo,
            "refs/remotes/netground/main",
            &[("a.txt", b"v2")],
            "c2",
            &[c1],
            false,
        );
        std::fs::create_dir(dir.path().join(".netground")).unwrap();
        std::fs::write(
            dir.path().join(".netground").join("checkout-rollback"),
            b"file-not-dir",
        )
        .unwrap();

        let err = checkout_ref_safely(
            dir.path(),
            "refs/remotes/netground/main",
            SafeCheckoutOptions {
                require_fast_forward: true,
                allow_unborn_head: false,
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, VcsError::InvalidPath(_)),
            "expected InvalidPath for non-dir checkout-rollback, got {err:?}"
        );
        assert_eq!(std::fs::read(dir.path().join("a.txt")).unwrap(), b"v1");
        assert_eq!(head_oid(dir.path()), c1);
    }

    // 3. .netground and .netground/checkout-rollback as symlink/junction to outside dir.
    #[cfg(any(windows, unix))]
    {
        let dir = TempDir::new().unwrap();
        let outside = TempDir::new().unwrap();
        let sentinel = outside.path().join("sentinel.txt");
        std::fs::write(&sentinel, b"outside-must-survive").unwrap();

        let repo = init_repo(dir.path());
        let c1 = commit_snapshot(
            &repo,
            "refs/heads/main",
            &[("a.txt", b"v1")],
            "c1",
            &[],
            true,
        );
        commit_snapshot(
            &repo,
            "refs/remotes/netground/main",
            &[("a.txt", b"v2")],
            "c2",
            &[c1],
            false,
        );

        let ng_link = dir.path().join(".netground");
        #[cfg(windows)]
        let linked = try_create_windows_junction(&ng_link, outside.path());
        #[cfg(unix)]
        let linked = try_create_dir_symlink(&ng_link, outside.path());
        if linked {
            let err = checkout_ref_safely(
                dir.path(),
                "refs/remotes/netground/main",
                SafeCheckoutOptions {
                    require_fast_forward: true,
                    allow_unborn_head: false,
                },
            )
            .unwrap_err();
            assert!(
                matches!(err, VcsError::InvalidPath(_)),
                "expected InvalidPath for linked .netground, got {err:?}"
            );
            assert_eq!(std::fs::read(&sentinel).unwrap(), b"outside-must-survive");
            assert_eq!(dir_entry_names(outside.path()), vec!["sentinel.txt"]);
            assert_eq!(std::fs::read(dir.path().join("a.txt")).unwrap(), b"v1");
            assert_eq!(head_oid(dir.path()), c1);
            let _ = std::fs::remove_dir(&ng_link);

            // Now link .netground/checkout-rollback instead.
            std::fs::create_dir(&ng_link).unwrap();
            let rb_link = ng_link.join("checkout-rollback");
            #[cfg(windows)]
            let rb_linked = try_create_windows_junction(&rb_link, outside.path());
            #[cfg(unix)]
            let rb_linked = try_create_dir_symlink(&rb_link, outside.path());
            assert!(rb_linked, "failed to link checkout-rollback");

            let err = checkout_ref_safely(
                dir.path(),
                "refs/remotes/netground/main",
                SafeCheckoutOptions {
                    require_fast_forward: true,
                    allow_unborn_head: false,
                },
            )
            .unwrap_err();
            assert!(
                matches!(err, VcsError::InvalidPath(_)),
                "expected InvalidPath for linked checkout-rollback, got {err:?}"
            );
            assert_eq!(std::fs::read(&sentinel).unwrap(), b"outside-must-survive");
            assert_eq!(dir_entry_names(outside.path()), vec!["sentinel.txt"]);
            assert_eq!(std::fs::read(dir.path().join("a.txt")).unwrap(), b"v1");
            assert_eq!(head_oid(dir.path()), c1);
            let _ = std::fs::remove_dir(&rb_link);
        }
    }
}

#[test]
fn untracked_dir_file_ancestor_and_descendant_collisions_block_checkout() {
    let dir = TempDir::new().unwrap();
    let repo = init_repo(dir.path());

    let c1 = commit_snapshot(
        &repo,
        "refs/heads/main",
        &[("base.txt", b"v1")],
        "c1",
        &[],
        true,
    );
    commit_snapshot(
        &repo,
        "refs/remotes/netground/main",
        &[
            ("base.txt", b"v2"),
            ("pkg/sub/file.rs", b"incoming"),
            ("leaf", b"incoming-file"),
        ],
        "c2",
        &[c1],
        false,
    );

    // Ancestor-is-file ("pkg") and descendant-under-file ("leaf/child.txt") both collide.
    write_worktree_file(dir.path(), "pkg", b"untracked-file-blocking-dir");
    write_worktree_file(
        dir.path(),
        "leaf/child.txt",
        b"untracked-child-blocking-file",
    );
    write_worktree_file(dir.path(), "unrelated.txt", b"ok");

    let err = checkout_ref_safely(
        dir.path(),
        "refs/remotes/netground/main",
        SafeCheckoutOptions {
            require_fast_forward: true,
            allow_unborn_head: false,
        },
    )
    .unwrap_err();

    match err {
        VcsError::UntrackedCollision { paths } => {
            assert_eq!(paths, vec!["leaf/child.txt".to_string(), "pkg".to_string()]);
        }
        other => panic!("expected UntrackedCollision, got {other:?}"),
    }
    assert_eq!(std::fs::read(dir.path().join("base.txt")).unwrap(), b"v1");
    assert_eq!(head_oid(dir.path()), c1);
}
