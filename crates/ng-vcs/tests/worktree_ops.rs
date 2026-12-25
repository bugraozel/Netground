use std::collections::HashSet;
use std::path::{Path, PathBuf};

use gix::objs::tree::EntryKind;
use ng_vcs::{
    compute_commit_diff, compute_repo_diff, create_worktree_commit, export_git_objects_bundle,
    inspect_repo_status, VcsError, MAX_DIFF_OUTPUT_BYTES,
};
use tempfile::TempDir;

fn init_main_repo(dir: &Path) -> gix::Repository {
    let repo = gix::init(dir).expect("init repo");
    std::fs::write(dir.join(".git").join("HEAD"), "ref: refs/heads/main\n")
        .expect("set unborn HEAD to main");
    repo
}

fn write_file(root: &Path, rel: &str, bytes: &[u8]) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(full, bytes).expect("write file");
}

fn collect_commit_tree_paths(repo_path: &Path, oid_hex: &str) -> Vec<String> {
    let repo = gix::open(repo_path).expect("open repo");
    let oid = gix::ObjectId::from_hex(oid_hex.as_bytes()).expect("valid oid hex");
    let commit = repo.find_commit(oid).expect("find commit");
    let tree = commit.tree().expect("commit tree");
    let mut out = Vec::new();
    let mut stack = vec![(tree.id, String::new())];
    while let Some((tree_id, prefix)) = stack.pop() {
        let obj = repo.find_tree(tree_id).expect("find tree");
        let decoded = obj.decode().expect("decode tree");
        for entry in decoded.entries {
            let name = std::str::from_utf8(entry.filename.as_ref()).expect("utf8 name");
            let full = if prefix.is_empty() {
                name.to_owned()
            } else {
                format!("{prefix}/{name}")
            };
            if entry.mode.kind() == EntryKind::Tree {
                stack.push((entry.oid.to_owned(), full));
            } else {
                out.push(full);
            }
        }
    }
    out.sort();
    out
}

fn read_commit_blob(repo_path: &Path, oid_hex: &str, rel_path: &str) -> Vec<u8> {
    let repo = gix::open(repo_path).expect("open repo");
    let oid = gix::ObjectId::from_hex(oid_hex.as_bytes()).expect("valid oid hex");
    let commit = repo.find_commit(oid).expect("find commit");
    let tree = commit.tree().expect("commit tree");
    let entry = tree
        .lookup_entry_by_path(rel_path)
        .expect("lookup")
        .expect("entry exists");
    let data = repo
        .find_blob(entry.object_id())
        .expect("blob")
        .data
        .clone();
    data
}

fn try_create_symlink_or_junction(link_path: &Path, target_dir: &Path) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        if std::os::unix::fs::symlink(target_dir, link_path).is_ok() {
            return Some(link_path.to_path_buf());
        }
        None
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(target_dir, link_path).is_ok() {
            return Some(link_path.to_path_buf());
        }
        let status = std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link_path.to_string_lossy(),
                &target_dir.to_string_lossy(),
            ])
            .output();
        if let Ok(output) = status {
            if output.status.success() {
                return Some(link_path.to_path_buf());
            }
        }
        None
    }
}

#[test]
fn status_diff_and_commit_roundtrip_in_pure_rust() {
    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());

    write_file(dir.path(), "src/lib.rs", b"fn a() {}\n");
    write_file(
        dir.path(),
        ".netground/repo.bin",
        b"super-secret-netground-metadata",
    );

    let (oid1, count1) =
        create_worktree_commit(dir.path(), "init", "Alice", "alice@example.invalid", None)
            .expect("initial commit");
    assert_eq!(count1, 1);

    let status1 = inspect_repo_status(dir.path()).expect("status after init");
    assert_eq!(status1.head_branch.as_deref(), Some("main"));
    assert_eq!(status1.head_oid.as_deref(), Some(oid1.as_str()));
    assert!(status1.modified.is_empty());
    assert!(status1.added.is_empty());
    assert!(status1.deleted.is_empty());
    assert!(status1.untracked.is_empty());

    write_file(dir.path(), "src/lib.rs", b"fn a() { 1 }\n");
    write_file(dir.path(), "notes.txt", b"hello team\n");
    write_file(dir.path(), "bin.dat", b"\x00\x01\x02raw-binary-secret\xff");

    let status2 = inspect_repo_status(dir.path()).expect("status with changes");
    assert_eq!(status2.modified, vec!["src/lib.rs"]);
    assert_eq!(status2.untracked, vec!["bin.dat", "notes.txt"]);
    assert!(status2.added.is_empty());
    assert!(status2.deleted.is_empty());

    let wt_diff = compute_repo_diff(dir.path(), None, None).expect("worktree diff");
    assert!(wt_diff.contains("-fn a() {}"), "diff was:\n{wt_diff}");
    assert!(wt_diff.contains("+fn a() { 1 }"), "diff was:\n{wt_diff}");
    assert!(wt_diff.contains("+hello team"), "diff was:\n{wt_diff}");
    assert!(
        wt_diff.contains("Binary files a/bin.dat and b/bin.dat differ"),
        "diff was:\n{wt_diff}"
    );
    assert!(!wt_diff.contains("raw-binary-secret"));
    assert!(!wt_diff.contains(".netground"));

    let (oid2, count2) =
        create_worktree_commit(dir.path(), "update", "Alice", "alice@example.invalid", None)
            .expect("second commit");
    assert_eq!(count2, 3);
    assert_ne!(oid1, oid2);

    let status3 = inspect_repo_status(dir.path()).expect("status after second commit");
    assert_eq!(status3.head_oid.as_deref(), Some(oid2.as_str()));
    assert!(status3.modified.is_empty());
    assert!(status3.untracked.is_empty());

    let rev_diff = compute_repo_diff(dir.path(), Some(&oid1), Some(&oid2)).expect("rev diff");
    assert!(rev_diff.contains("-fn a() {}"), "diff was:\n{rev_diff}");
    assert!(rev_diff.contains("+fn a() { 1 }"), "diff was:\n{rev_diff}");
    assert!(rev_diff.contains("+hello team"), "diff was:\n{rev_diff}");
    assert!(
        rev_diff.contains("Binary files a/bin.dat and b/bin.dat differ"),
        "diff was:\n{rev_diff}"
    );
    assert!(!rev_diff.contains("raw-binary-secret"));

    assert_eq!(
        compute_repo_diff(dir.path(), Some(&oid2), Some(&oid2)).unwrap(),
        ""
    );

    let committed_paths = collect_commit_tree_paths(dir.path(), &oid2);
    assert_eq!(committed_paths, vec!["bin.dat", "notes.txt", "src/lib.rs"]);
    assert!(!committed_paths.iter().any(|p| p.contains(".netground")));
    assert!(!committed_paths.iter().any(|p| p.contains(".git")));

    std::fs::remove_file(dir.path().join("notes.txt")).unwrap();
    let status_del = inspect_repo_status(dir.path()).expect("status after delete");
    assert_eq!(status_del.deleted, vec!["notes.txt"]);
    let del_diff = compute_repo_diff(dir.path(), None, None).expect("delete diff");
    assert!(del_diff.contains("+++ /dev/null"), "diff was:\n{del_diff}");
    assert!(del_diff.contains("-hello team"), "diff was:\n{del_diff}");
}

#[test]
fn partial_path_commit_preserves_untouched_files_and_supports_deletion() {
    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());

    write_file(dir.path(), "a.txt", b"a-v1\n");
    write_file(dir.path(), "b.txt", b"b-v1\n");
    write_file(dir.path(), "c.txt", b"c-v1\n");
    let (_oid1, c1) =
        create_worktree_commit(dir.path(), "init", "Alice", "alice@example.invalid", None).unwrap();
    assert_eq!(c1, 3);

    write_file(dir.path(), "a.txt", b"a-v2\n");
    write_file(dir.path(), "b.txt", b"b-v2\n");
    std::fs::remove_file(dir.path().join("c.txt")).unwrap();
    write_file(dir.path(), "d.txt", b"d-v1\n");

    let selected = vec!["b.txt".to_string(), "c.txt".to_string()];
    let (oid2, c2) = create_worktree_commit(
        dir.path(),
        "partial",
        "Alice",
        "alice@example.invalid",
        Some(&selected),
    )
    .expect("partial commit");
    assert_eq!(c2, 2);

    assert_eq!(
        collect_commit_tree_paths(dir.path(), &oid2),
        vec!["a.txt", "b.txt"]
    );
    assert_eq!(read_commit_blob(dir.path(), &oid2, "a.txt"), b"a-v1\n");
    assert_eq!(read_commit_blob(dir.path(), &oid2, "b.txt"), b"b-v2\n");

    let status = inspect_repo_status(dir.path()).unwrap();
    assert_eq!(status.modified, vec!["a.txt"]);
    assert_eq!(status.untracked, vec!["d.txt"]);
    assert!(status.deleted.is_empty());
}

#[test]
fn empty_commit_is_rejected() {
    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());
    write_file(dir.path(), "file.txt", b"hello\n");

    let (oid1, _) =
        create_worktree_commit(dir.path(), "init", "Alice", "alice@example.invalid", None).unwrap();

    let err = create_worktree_commit(dir.path(), "noop", "Alice", "alice@example.invalid", None)
        .expect_err("empty commit must fail");
    match err {
        VcsError::Git(msg) => assert!(msg.contains("nothing to commit"), "unexpected msg: {msg}"),
        other => panic!("expected VcsError::Git, got {other:?}"),
    }

    let empty_paths: Vec<String> = Vec::new();
    let err2 = create_worktree_commit(
        dir.path(),
        "noop-empty-list",
        "Alice",
        "alice@example.invalid",
        Some(&empty_paths),
    )
    .expect_err("empty path list commit must fail");
    assert!(matches!(err2, VcsError::Git(_)));

    let status = inspect_repo_status(dir.path()).unwrap();
    assert_eq!(status.head_oid.as_deref(), Some(oid1.as_str()));
}

#[test]
fn diff_detects_invalid_utf8_binary_and_truncates_at_512_kib() {
    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());

    write_file(dir.path(), "invalid_utf8.bin", b"\xff\xfe\xfdnot-utf8");
    let big_content =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n".repeat(12_000);
    assert!(big_content.len() > MAX_DIFF_OUTPUT_BYTES);
    write_file(dir.path(), "large.txt", big_content.as_bytes());

    let diff = compute_repo_diff(dir.path(), None, None).expect("bounded diff");
    assert!(
        diff.contains("Binary files a/invalid_utf8.bin and b/invalid_utf8.bin differ"),
        "missing binary marker"
    );
    assert!(
        diff.len() <= MAX_DIFF_OUTPUT_BYTES,
        "diff exceeded cap: {}",
        diff.len()
    );
    assert!(
        diff.ends_with("\n... [diff truncated at 512 KiB]\n"),
        "missing truncation suffix"
    );
}

#[test]
fn diff_resolves_branch_names_and_head_revs() {
    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());

    write_file(dir.path(), "app.txt", b"v1\n");
    let (oid1, _) =
        create_worktree_commit(dir.path(), "c1", "Alice", "alice@example.invalid", None).unwrap();

    write_file(dir.path(), "app.txt", b"v2\n");
    let (_oid2, _) =
        create_worktree_commit(dir.path(), "c2", "Alice", "alice@example.invalid", None).unwrap();

    let by_branch = compute_repo_diff(dir.path(), Some(&oid1), Some("main")).unwrap();
    let by_ref = compute_repo_diff(dir.path(), Some(&oid1), Some("refs/heads/main")).unwrap();
    let by_head = compute_repo_diff(dir.path(), Some(&oid1), Some("HEAD")).unwrap();
    assert_eq!(by_branch, by_ref);
    assert_eq!(by_branch, by_head);
    assert!(by_branch.contains("-v1"));
    assert!(by_branch.contains("+v2"));

    write_file(dir.path(), "app.txt", b"v3\n");
    let base_to_wt = compute_repo_diff(dir.path(), Some(&oid1), None).unwrap();
    assert!(base_to_wt.contains("-v1"));
    assert!(base_to_wt.contains("+v3"));

    assert!(matches!(
        compute_repo_diff(dir.path(), Some("no-such-revision-xyz"), None),
        Err(VcsError::Git(_))
    ));
}

#[test]
fn unborn_repo_status_and_diff() {
    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());
    write_file(dir.path(), "readme.md", b"# Hello\n");

    let status = inspect_repo_status(dir.path()).unwrap();
    assert_eq!(status.head_branch.as_deref(), Some("main"));
    assert_eq!(status.head_oid, None);
    assert_eq!(status.untracked, vec!["readme.md"]);

    let diff = compute_repo_diff(dir.path(), None, None).unwrap();
    assert!(diff.contains("--- /dev/null"));
    assert!(diff.contains("+++ b/readme.md"));
    assert!(diff.contains("+# Hello"));
}

#[test]
fn excludes_internal_aliases_and_rejects_unsafe_explicit_paths() {
    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());

    write_file(dir.path(), "ok.txt", b"visible\n");
    write_file(dir.path(), ".netground/repo.bin", b"ng-secret");
    write_file(dir.path(), "netgro~1/repo.bin", b"ng-alias-secret");
    write_file(dir.path(), "git~1/config", b"git-alias-secret");

    let status = inspect_repo_status(dir.path()).unwrap();
    assert_eq!(status.untracked, vec!["ok.txt"]);

    let diff = compute_repo_diff(dir.path(), None, None).unwrap();
    assert!(!diff.contains("ng-secret"));
    assert!(!diff.contains("ng-alias-secret"));
    assert!(!diff.contains("git-alias-secret"));

    let (oid, count) =
        create_worktree_commit(dir.path(), "safe", "Alice", "alice@example.invalid", None).unwrap();
    assert_eq!(count, 1);
    assert_eq!(collect_commit_tree_paths(dir.path(), &oid), vec!["ok.txt"]);

    let bad_paths = [
        "../escape.txt",
        "src/../../escape.txt",
        ".git/config",
        ".GIT/HEAD",
        ".netground/repo.bin",
        ".NETGROUND/repo.bin",
        "GIT~1/config",
        "NETGRO~1/repo.bin",
        "CON",
        "src/aux.txt",
        "src\\lib.rs",
        "/abs/path.txt",
        "C:drive.txt",
        "trailing.",
        "trailing ",
        "",
        "src//lib.rs",
    ];
    for bad in bad_paths {
        let res = create_worktree_commit(
            dir.path(),
            "bad",
            "Alice",
            "alice@example.invalid",
            Some(&[bad.to_string()]),
        );
        assert!(
            matches!(res, Err(VcsError::InvalidPath(_))),
            "expected InvalidPath for {bad:?}, got {res:?}"
        );
    }
}

#[test]
fn does_not_follow_symlinks_or_junctions_and_rejects_them_in_commit() {
    let outside = TempDir::new().unwrap();
    write_file(outside.path(), "secret.txt", b"TOP-SECRET-OUTSIDE-REPO\n");

    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());
    write_file(dir.path(), "safe.txt", b"inside\n");

    let link_path = dir.path().join("ext_link");
    if try_create_symlink_or_junction(&link_path, outside.path()).is_none() {
        eprintln!("skipping symlink/junction test: OS disallowed unprivileged creation");
        return;
    }

    let status = inspect_repo_status(dir.path()).expect("status skips link");
    assert_eq!(status.untracked, vec!["safe.txt"]);

    let diff = compute_repo_diff(dir.path(), None, None).expect("diff skips link");
    assert!(!diff.contains("TOP-SECRET-OUTSIDE-REPO"));
    assert!(diff.contains("+inside"));

    let explicit = create_worktree_commit(
        dir.path(),
        "explicit-link",
        "Alice",
        "alice@example.invalid",
        Some(&["ext_link/secret.txt".to_string()]),
    );
    assert!(
        matches!(explicit, Err(VcsError::InvalidPath(_))),
        "expected InvalidPath for symlink traversal, got {explicit:?}"
    );

    let full = create_worktree_commit(
        dir.path(),
        "full-with-link",
        "Alice",
        "alice@example.invalid",
        None,
    );
    assert!(
        matches!(full, Err(VcsError::InvalidPath(_))),
        "expected InvalidPath when worktree contains symlink/junction, got {full:?}"
    );
}

#[test]
fn canonical_git_tree_sort_order_and_bundle_export() {
    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());

    write_file(dir.path(), "a/file.rs", b"pub fn x() {}\n");
    write_file(dir.path(), "a-b", b"dash\n");
    write_file(dir.path(), "a.txt", b"dot\n");

    let (oid, count) =
        create_worktree_commit(dir.path(), "sort", "Alice", "alice@example.invalid", None).unwrap();
    assert_eq!(count, 3);

    let repo = gix::open(dir.path()).unwrap();
    let commit = repo
        .find_commit(gix::ObjectId::from_hex(oid.as_bytes()).unwrap())
        .unwrap();
    let tree = commit.tree().unwrap();
    let decoded = tree.decode().unwrap();
    let names: Vec<String> = decoded
        .entries
        .iter()
        .map(|e| std::str::from_utf8(e.filename.as_ref()).unwrap().to_owned())
        .collect();
    assert_eq!(names, vec!["a-b", "a.txt", "a"]);

    let (bundle, refs, exported) = export_git_objects_bundle(dir.path(), &HashSet::new()).unwrap();
    assert!(!bundle.is_empty());
    assert_eq!(refs.get("refs/heads/main"), Some(&oid));
    assert!(exported.contains(&oid));
}

#[test]
fn diff_emits_separate_hunks_with_context() {
    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());

    let original: Vec<String> = (1..=30).map(|i| format!("line {i}")).collect();
    write_file(
        dir.path(),
        "doc.txt",
        format!("{}\n", original.join("\n")).as_bytes(),
    );
    create_worktree_commit(dir.path(), "init", "Alice", "alice@example.invalid", None).unwrap();

    let mut updated = original;
    updated[2] = "line 3 edited".to_string();
    updated[26] = "line 27 edited".to_string();
    write_file(
        dir.path(),
        "doc.txt",
        format!("{}\n", updated.join("\n")).as_bytes(),
    );

    let diff = compute_repo_diff(dir.path(), None, None).unwrap();
    let hunk_count = diff.lines().filter(|l| l.starts_with("@@ ")).count();
    assert_eq!(hunk_count, 2, "expected 2 hunks, got:\n{diff}");
    assert!(diff.contains("-line 3\n+line 3 edited"));
    assert!(diff.contains("-line 27\n+line 27 edited"));
}

#[test]
fn diff_handles_oversized_worktree_file_without_oom() {
    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());

    let oversized = vec![b'x'; 16 * 1024 * 1024 + 32];
    write_file(dir.path(), "huge.txt", &oversized);

    let diff = compute_repo_diff(dir.path(), None, None).expect("oversized diff should succeed");
    assert!(
        diff.contains("huge.txt") && diff.contains("16 MiB"),
        "expected size-limit notice, got:\n{diff}"
    );
}

#[test]
fn diff_skips_unchanged_oversized_tracked_file_without_phantom_diff() {
    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());

    let oversized = vec![b'y'; 16 * 1024 * 1024 + 32];
    write_file(dir.path(), "huge.bin", &oversized);
    create_worktree_commit(dir.path(), "init", "Alice", "alice@example.invalid", None)
        .expect("commit oversized tracked file");

    let status = inspect_repo_status(dir.path()).expect("status");
    assert!(status.modified.is_empty());
    assert!(status.untracked.is_empty());

    let diff = compute_repo_diff(dir.path(), None, None).expect("diff");
    assert_eq!(diff, "", "unchanged oversized file emitted phantom diff");
}

#[test]
fn preserves_submodule_gitlink_without_inlining_files() {
    let dir = TempDir::new().unwrap();
    let repo = init_main_repo(dir.path());

    let sub_tree = repo.empty_tree().id;
    let sig = gix::actor::Signature {
        name: "Alice".into(),
        email: "alice@example.invalid".into(),
        time: gix::date::Time {
            seconds: 1_700_000_000,
            offset: 0,
        },
    };
    let mut time_buf = Default::default();
    let sig_ref = sig.to_ref(&mut time_buf);
    let sub_commit_oid = repo
        .commit_as(
            sig_ref,
            sig_ref,
            "refs/heads/sub-target",
            "submodule target commit",
            sub_tree,
            Vec::<gix::ObjectId>::new(),
        )
        .expect("sub commit")
        .detach();

    let app_blob = repo.write_blob(b"v1\n").expect("write blob").detach();
    let mut editor = repo.empty_tree().edit().expect("tree editor");
    editor
        .upsert("app.txt", EntryKind::Blob, app_blob)
        .expect("insert app");
    editor
        .upsert("vendor/sub", EntryKind::Commit, sub_commit_oid)
        .expect("insert gitlink");
    let root_tree = editor.write().expect("write root tree").detach();
    repo.commit_as(
        sig_ref,
        sig_ref,
        "refs/heads/main",
        "with submodule",
        root_tree,
        Vec::<gix::ObjectId>::new(),
    )
    .expect("commit with submodule");

    write_file(dir.path(), "app.txt", b"v1\n");
    write_file(dir.path(), "vendor/sub/inside.rs", b"pub fn sub() {}\n");

    let status = inspect_repo_status(dir.path()).expect("status with submodule");
    assert!(
        status.modified.is_empty(),
        "modified: {:?}",
        status.modified
    );
    assert!(status.deleted.is_empty(), "deleted: {:?}", status.deleted);
    assert!(
        status.untracked.is_empty(),
        "untracked: {:?}",
        status.untracked
    );
    assert_eq!(compute_repo_diff(dir.path(), None, None).unwrap(), "");

    let check_gitlink = |oid_hex: &str| {
        let reopened = gix::open(dir.path()).unwrap();
        let commit = reopened
            .find_commit(gix::ObjectId::from_hex(oid_hex.as_bytes()).unwrap())
            .unwrap();
        let tree = commit.tree().unwrap();
        let entry = tree
            .lookup_entry_by_path("vendor/sub")
            .unwrap()
            .expect("gitlink entry must be preserved");
        assert_eq!(entry.mode().kind(), EntryKind::Commit);
        assert_eq!(entry.object_id(), sub_commit_oid);
        assert!(
            tree.lookup_entry_by_path("vendor/sub/inside.rs")
                .unwrap()
                .is_none(),
            "submodule file must not be inlined"
        );
    };

    write_file(dir.path(), "app.txt", b"v2\n");
    let (partial_oid, partial_count) = create_worktree_commit(
        dir.path(),
        "partial",
        "Alice",
        "alice@example.invalid",
        Some(&["app.txt".to_string()]),
    )
    .expect("partial commit preserves gitlink");
    assert_eq!(partial_count, 1);
    check_gitlink(&partial_oid);

    write_file(dir.path(), "app.txt", b"v3\n");
    let (full_oid, full_count) =
        create_worktree_commit(dir.path(), "full", "Alice", "alice@example.invalid", None)
            .expect("full commit preserves gitlink");
    assert_eq!(full_count, 1);
    check_gitlink(&full_oid);

    for bad in ["vendor/sub", "vendor/sub/inside.rs"] {
        let res = create_worktree_commit(
            dir.path(),
            "touch-sub",
            "Alice",
            "alice@example.invalid",
            Some(&[bad.to_string()]),
        );
        assert!(
            matches!(res, Err(VcsError::InvalidPath(_))),
            "expected InvalidPath for {bad:?}, got {res:?}"
        );
    }
}

#[test]
fn diff_reports_crlf_to_lf_and_trailing_newline_changes_with_hunk_header() {
    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());

    write_file(dir.path(), "eol.txt", b"foo\r\n");
    create_worktree_commit(dir.path(), "crlf", "Alice", "alice@example.invalid", None).unwrap();

    write_file(dir.path(), "eol.txt", b"foo\n");
    let crlf_diff = compute_repo_diff(dir.path(), None, None).unwrap();
    assert!(
        crlf_diff.contains("@@ -1,1 +1,1 @@\n-foo\r\n+foo\n"),
        "expected real CRLF->LF hunk, got: {crlf_diff:?}"
    );
    assert!(
        !crlf_diff.contains("\\ No newline at end of file"),
        "unexpected no-newline marker in: {crlf_diff:?}"
    );

    write_file(dir.path(), "eof.txt", b"bar");
    create_worktree_commit(dir.path(), "no-nl", "Alice", "alice@example.invalid", None).unwrap();

    write_file(dir.path(), "eof.txt", b"bar\n");
    let eof_diff = compute_repo_diff(dir.path(), None, None).unwrap();
    assert!(
        eof_diff.contains("@@ -1,1 +1,1 @@\n-bar\n\\ No newline at end of file\n+bar\n"),
        "expected hunk header with trailing newline marker, got: {eof_diff:?}"
    );
}

#[test]
fn diff_empty_file_to_multiline_and_back() {
    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());

    write_file(dir.path(), "empty.txt", b"");
    write_file(dir.path(), "full.txt", b"a\nb\nc\n");
    create_worktree_commit(dir.path(), "init", "Alice", "alice@example.invalid", None).unwrap();

    write_file(dir.path(), "empty.txt", b"line1\nline2\nline3\n");
    write_file(dir.path(), "full.txt", b"");

    let diff = compute_repo_diff(dir.path(), None, None).unwrap();
    assert!(
        diff.contains("@@ -0,0 +1,3 @@\n+line1\n+line2\n+line3\n"),
        "expected pure insertion hunk, got: {diff:?}"
    );
    assert!(
        diff.contains("@@ -1,3 +0,0 @@\n-a\n-b\n-c\n"),
        "expected pure deletion hunk, got: {diff:?}"
    );
}

#[test]
fn rejects_case_variant_gitlink_and_case_colliding_partial_paths() {
    let dir = TempDir::new().unwrap();
    let repo = init_main_repo(dir.path());

    let sub_tree = repo.empty_tree().id;
    let sig = gix::actor::Signature {
        name: "Alice".into(),
        email: "alice@example.invalid".into(),
        time: gix::date::Time {
            seconds: 1_700_000_000,
            offset: 0,
        },
    };
    let mut time_buf = Default::default();
    let sig_ref = sig.to_ref(&mut time_buf);
    let sub_commit_oid = repo
        .commit_as(
            sig_ref,
            sig_ref,
            "refs/heads/sub-target",
            "submodule target commit",
            sub_tree,
            Vec::<gix::ObjectId>::new(),
        )
        .expect("sub commit")
        .detach();

    let app_blob = repo.write_blob(b"v1\n").expect("write app blob").detach();
    let mut src_editor = repo.empty_tree().edit().expect("src tree editor");
    src_editor
        .upsert("App.rs", EntryKind::Blob, app_blob)
        .expect("insert App.rs");
    let src_tree = src_editor.write().expect("write src tree").detach();

    let mut root_editor = repo.empty_tree().edit().expect("root tree editor");
    root_editor
        .upsert("src", EntryKind::Tree, src_tree)
        .expect("insert src tree");
    root_editor
        .upsert("vendor/Sub", EntryKind::Commit, sub_commit_oid)
        .expect("insert mixed-case gitlink");
    let root_tree = root_editor.write().expect("write root tree").detach();
    let base_oid = repo
        .commit_as(
            sig_ref,
            sig_ref,
            "refs/heads/main",
            "base with mixed-case entries",
            root_tree,
            Vec::<gix::ObjectId>::new(),
        )
        .expect("base commit")
        .detach()
        .to_hex()
        .to_string();

    write_file(dir.path(), "src/App.rs", b"v2\n");
    write_file(dir.path(), "vendor/Sub/file.rs", b"pub fn sub() {}\n");

    // Case-variant gitlink bypass attempts must be rejected before touching git tree.
    for bad in [
        "vendor/sub",
        "vendor/sub/file.rs",
        "VENDOR/SUB/file.rs",
        "Vendor/sub/nested/deep.rs",
    ] {
        let err = create_worktree_commit(
            dir.path(),
            "bypass-sub",
            "Alice",
            "alice@example.invalid",
            Some(&[bad.to_string()]),
        )
        .expect_err("case-variant gitlink path must be rejected");
        match err {
            VcsError::InvalidPath(msg) => {
                assert!(msg.contains("submodule"), "unexpected msg: {msg}");
            }
            other => panic!("expected InvalidPath for {bad:?}, got {other:?}"),
        }
    }

    // Case-colliding partial path against tracked `src/App.rs` must be rejected.
    let err = create_worktree_commit(
        dir.path(),
        "case-collide",
        "Alice",
        "alice@example.invalid",
        Some(&["src/app.rs".to_string()]),
    )
    .expect_err("case-colliding tracked path must be rejected");
    match err {
        VcsError::InvalidPath(msg) => {
            assert!(
                msg.contains("collides case-insensitively"),
                "unexpected msg: {msg}"
            );
        }
        other => panic!("expected InvalidPath, got {other:?}"),
    }

    // Case-colliding pair inside the same partial paths list must also be rejected.
    write_file(dir.path(), "src/new.rs", b"pub fn n() {}\n");
    let pair_err = create_worktree_commit(
        dir.path(),
        "pair-collide",
        "Alice",
        "alice@example.invalid",
        Some(&["src/new.rs".to_string(), "src/New.rs".to_string()]),
    )
    .expect_err("case-colliding pair in paths must be rejected");
    match pair_err {
        VcsError::InvalidPath(msg) => {
            assert!(
                msg.contains("collides case-insensitively"),
                "unexpected msg: {msg}"
            );
        }
        other => panic!("expected InvalidPath, got {other:?}"),
    }

    // Exact-case tracked path still commits cleanly and keeps a single entry.
    let (next_oid, count) = create_worktree_commit(
        dir.path(),
        "exact-case",
        "Alice",
        "alice@example.invalid",
        Some(&["src/App.rs".to_string()]),
    )
    .expect("exact-case path must succeed");
    assert_eq!(count, 1);
    assert_ne!(next_oid, base_oid);
    assert_eq!(
        collect_commit_tree_paths(dir.path(), &next_oid),
        vec!["src/App.rs", "vendor/Sub"]
    );
}

#[test]
fn rejects_partial_path_exceeding_max_tree_depth() {
    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());

    let deep_path = (0..257)
        .map(|i| format!("d{i}"))
        .collect::<Vec<_>>()
        .join("/");
    let err = create_worktree_commit(
        dir.path(),
        "too-deep",
        "Alice",
        "alice@example.invalid",
        Some(&[deep_path]),
    )
    .expect_err("257-segment path must be rejected");
    match err {
        VcsError::InvalidPath(msg) => {
            assert!(
                msg.contains("maximum nesting depth"),
                "unexpected msg: {msg}"
            );
        }
        other => panic!("expected InvalidPath, got {other:?}"),
    }
}

#[test]
fn compute_commit_diff_handles_root_commit_and_deep_history_commits() {
    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());

    // Root commit with text + binary files.
    write_file(dir.path(), "root.txt", b"root line 1\nroot line 2\n");
    write_file(dir.path(), "bin.dat", b"\x00\x01root-bin-secret\xff");
    let (root_oid, _) =
        create_worktree_commit(dir.path(), "root", "Alice", "alice@example.invalid", None).unwrap();

    // Advance 55 more commits so root and early commits are older than 50 commits from HEAD.
    let mut commit_2_oid = String::new();
    let mut commit_3_oid = String::new();
    for i in 1..=55 {
        write_file(dir.path(), "root.txt", format!("line v{i}\n").as_bytes());
        let (oid, _) = create_worktree_commit(
            dir.path(),
            &format!("commit {i}"),
            "Alice",
            "alice@example.invalid",
            None,
        )
        .unwrap();
        if i == 2 {
            commit_2_oid = oid;
        } else if i == 3 {
            commit_3_oid = oid;
        }
    }

    // Root commit must diff empty_tree -> root_oid (all additions, never deletions from HEAD).
    let root_diff = compute_commit_diff(dir.path(), &root_oid).expect("root commit diff");
    assert!(
        root_diff.contains("--- /dev/null\n+++ b/root.txt\n"),
        "{root_diff}"
    );
    assert!(root_diff.contains("+root line 1\n"), "{root_diff}");
    assert!(root_diff.contains("+root line 2\n"), "{root_diff}");
    assert!(
        !root_diff.contains("-line v55"),
        "must not diff backwards from HEAD:\n{root_diff}"
    );
    assert!(root_diff.contains("Binary files a/bin.dat and b/bin.dat differ"));
    assert!(!root_diff.contains("root-bin-secret"));

    // Deep non-root commit (> 50 behind HEAD) must diff parent0 -> commit_oid.
    let deep_diff = compute_commit_diff(dir.path(), &commit_3_oid).expect("deep commit diff");
    let expected = compute_repo_diff(dir.path(), Some(&commit_2_oid), Some(&commit_3_oid)).unwrap();
    assert_eq!(deep_diff, expected);
    assert!(deep_diff.contains("-line v2\n+line v3\n"), "{deep_diff}");
    assert!(
        !deep_diff.contains("line v55"),
        "must not reference HEAD:\n{deep_diff}"
    );

    assert!(matches!(
        compute_commit_diff(dir.path(), ""),
        Err(VcsError::Git(_))
    ));
    assert!(matches!(
        compute_commit_diff(dir.path(), "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"),
        Err(VcsError::Git(_))
    ));
}
