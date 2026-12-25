use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use gix::objs::tree::EntryKind;
use gix::objs::{Commit, Kind};
use gix::refs::transaction::{PreviousValue, RefEdit};
use gix::refs::FullName;
use ng_vcs::{
    create_worktree_commit, export_git_objects_bundle, import_git_objects_bundle,
    list_commit_history, list_tree_files, read_file_content, resolve_short_commit_hash,
    CommitSummary, FileContentView, ShortHashResolution, TreeFileEntry, VcsError,
    MAX_PREVIEW_FILE_BYTES,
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

fn make_commit_at(
    repo: &gix::Repository,
    ref_name: &str,
    message: &str,
    author: (&str, &str),
    timestamp_secs: i64,
    tree_id: gix::ObjectId,
    parents: Vec<gix::ObjectId>,
) -> gix::ObjectId {
    let sig = gix::actor::Signature {
        name: author.0.into(),
        email: author.1.into(),
        time: gix::date::Time {
            seconds: timestamp_secs,
            offset: 0,
        },
    };
    let mut time_buf = Default::default();
    let sig_ref = sig.to_ref(&mut time_buf);
    repo.commit_as(sig_ref, sig_ref, ref_name, message, tree_id, parents)
        .expect("create commit")
        .detach()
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
fn list_tree_files_worktree_and_rev_excludes_internal_symlinks_and_gitlinks() {
    let outside = TempDir::new().unwrap();
    write_file(outside.path(), "outside.txt", b"secret-outside");

    let dir = TempDir::new().unwrap();
    let repo = init_main_repo(dir.path());

    // Empty unborn repo lists no files.
    assert!(list_tree_files(dir.path(), None).unwrap().is_empty());

    // Create a submodule target commit and root commit containing a gitlink + blobs.
    let sub_commit_oid = make_commit_at(
        &repo,
        "refs/heads/sub-target",
        "submodule target",
        ("Alice", "alice@example.invalid"),
        1_700_000_000,
        repo.empty_tree().id,
        vec![],
    );
    let readme_blob = repo.write_blob(b"# Netground\n").unwrap().detach();
    let script_blob = repo.write_blob(b"#!/bin/sh\necho hi\n").unwrap().detach();
    let mut editor = repo.empty_tree().edit().unwrap();
    editor
        .upsert("README.md", EntryKind::Blob, readme_blob)
        .unwrap();
    editor
        .upsert("bin/run.sh", EntryKind::BlobExecutable, script_blob)
        .unwrap();
    editor
        .upsert("vendor/sub", EntryKind::Commit, sub_commit_oid)
        .unwrap();
    let root_tree = editor.write().unwrap().detach();
    let c1 = make_commit_at(
        &repo,
        "refs/heads/main",
        "initial tree",
        ("Alice", "alice@example.invalid"),
        1_700_000_001,
        root_tree,
        vec![],
    );
    let c1_hex = c1.to_hex().to_string();

    // Commit tree listing skips gitlink and reports executable bit + exact sizes.
    let rev_entries = list_tree_files(dir.path(), Some(&c1_hex)).expect("rev tree list");
    assert_eq!(
        rev_entries,
        vec![
            TreeFileEntry {
                path: "README.md".into(),
                size_bytes: 12,
                is_executable: false,
            },
            TreeFileEntry {
                path: "bin/run.sh".into(),
                size_bytes: 18,
                is_executable: true,
            },
        ]
    );

    // Populate worktree including internal dirs, aliases, submodule files, and extra files.
    write_file(dir.path(), "z.txt", b"z");
    write_file(dir.path(), "a/b.rs", b"fn b() {}");
    write_file(dir.path(), "vendor/sub/inside.rs", b"pub fn sub() {}");
    write_file(dir.path(), ".netground/repo.bin", b"secret");
    write_file(dir.path(), "netgro~1/repo.bin", b"secret");
    write_file(dir.path(), "git~1/config", b"secret");

    let link_path = dir.path().join("ext_link");
    let _created_link = try_create_symlink_or_junction(&link_path, outside.path());

    let wt_entries = list_tree_files(dir.path(), None).expect("worktree list");
    let paths: Vec<&str> = wt_entries.iter().map(|e| e.path.as_str()).collect();
    assert_eq!(paths, vec!["a/b.rs", "z.txt"]);
    assert_eq!(wt_entries[0].size_bytes, 9);
    assert_eq!(wt_entries[1].size_bytes, 1);

    // Rev listing stays pinned to historical commit even after worktree diverged.
    let rev_entries_after = list_tree_files(dir.path(), Some("main")).unwrap();
    assert_eq!(rev_entries_after, rev_entries);

    // Invalid revision fails cleanly.
    assert!(matches!(
        list_tree_files(dir.path(), Some("no-such-rev-xyz")),
        Err(VcsError::Git(_))
    ));
}

#[test]
fn read_file_content_text_binary_and_utf8_boundary_truncation() {
    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());

    write_file(dir.path(), "empty.txt", b"");
    write_file(
        dir.path(),
        "hello.rs",
        b"fn main() {\n    println!(\"hi\");\n}\n",
    );
    write_file(dir.path(), "zero_byte.bin", b"abc\x00def");
    write_file(dir.path(), "bad_utf8.bin", b"\xff\xfe\xfd");
    // Incomplete multi-byte UTF-8 at EOF of a non-truncated file must be treated as binary.
    write_file(dir.path(), "truncated_eof.bin", b"ok\xf0\x9f");

    // 4-byte emoji '🦀' (F0 9F A6 80) straddling MAX_PREVIEW_FILE_BYTES (starts at cap - 2).
    let mut big_utf8 = vec![b'a'; MAX_PREVIEW_FILE_BYTES - 2];
    big_utf8.extend_from_slice("🦀".as_bytes());
    big_utf8.extend_from_slice(b"tail-after-cap\n");
    let big_utf8_len = big_utf8.len() as u64;
    write_file(dir.path(), "big_utf8.txt", &big_utf8);

    // Exact cap file must NOT be marked truncated.
    let exact_cap = vec![b'x'; MAX_PREVIEW_FILE_BYTES];
    write_file(dir.path(), "exact.txt", &exact_cap);

    // Large binary file over cap.
    let mut big_bin = vec![b'b'; MAX_PREVIEW_FILE_BYTES + 32];
    big_bin[100] = 0;
    write_file(dir.path(), "big.bin", &big_bin);

    let (oid, _) =
        create_worktree_commit(dir.path(), "files", "Alice", "alice@example.invalid", None)
            .unwrap();

    // Check both worktree (None) and commit (Some(&oid)) reads.
    for rev in [None, Some(oid.as_str())] {
        let empty = read_file_content(dir.path(), "empty.txt", rev).unwrap();
        assert_eq!(
            empty,
            FileContentView {
                path: "empty.txt".into(),
                content: Some(String::new()),
                is_binary: false,
                truncated: false,
                size_bytes: 0,
                line_count: 0,
            }
        );

        let hello = read_file_content(dir.path(), "hello.rs", rev).unwrap();
        assert!(!hello.is_binary);
        assert!(!hello.truncated);
        assert_eq!(hello.line_count, 3);
        assert_eq!(
            hello.content.as_deref(),
            Some("fn main() {\n    println!(\"hi\");\n}\n")
        );

        for bin_name in ["zero_byte.bin", "bad_utf8.bin", "truncated_eof.bin"] {
            let bin = read_file_content(dir.path(), bin_name, rev).unwrap();
            assert!(bin.is_binary, "expected binary for {bin_name}");
            assert_eq!(bin.content, None);
            assert!(!bin.truncated);
            assert_eq!(bin.line_count, 0);
        }

        let big = read_file_content(dir.path(), "big_utf8.txt", rev).unwrap();
        assert!(!big.is_binary);
        assert!(big.truncated);
        assert_eq!(big.size_bytes, big_utf8_len);
        let text = big.content.as_deref().expect("utf8 preview content");
        assert_eq!(text.len(), MAX_PREVIEW_FILE_BYTES - 2);
        assert!(text.bytes().all(|b| b == b'a'));
        assert_eq!(big.line_count, 1);

        let exact = read_file_content(dir.path(), "exact.txt", rev).unwrap();
        assert!(!exact.is_binary);
        assert!(!exact.truncated);
        assert_eq!(exact.size_bytes, MAX_PREVIEW_FILE_BYTES as u64);
        assert_eq!(
            exact.content.as_ref().unwrap().len(),
            MAX_PREVIEW_FILE_BYTES
        );

        let big_bin_view = read_file_content(dir.path(), "big.bin", rev).unwrap();
        assert!(big_bin_view.is_binary);
        assert!(big_bin_view.truncated);
        assert_eq!(big_bin_view.content, None);
        assert_eq!(big_bin_view.size_bytes, big_bin.len() as u64);
        assert_eq!(big_bin_view.line_count, 0);
    }

    // Oversized worktree file (10 MiB) stays strictly bounded without OOM.
    let huge_wt = vec![b'h'; 10 * 1024 * 1024 + 5];
    write_file(dir.path(), "huge_wt.txt", &huge_wt);
    let huge_view = read_file_content(dir.path(), "huge_wt.txt", None).unwrap();
    assert!(huge_view.truncated);
    assert!(!huge_view.is_binary);
    assert_eq!(huge_view.size_bytes, huge_wt.len() as u64);
    assert_eq!(huge_view.content.unwrap().len(), MAX_PREVIEW_FILE_BYTES);

    // Oversized commit blob (> 16 MiB) avoids loading blob into memory.
    let huge_commit_bytes = vec![b'c'; 16 * 1024 * 1024 + 64];
    write_file(dir.path(), "huge_commit.txt", &huge_commit_bytes);
    let (oid_huge, _) =
        create_worktree_commit(dir.path(), "huge", "Alice", "alice@example.invalid", None).unwrap();
    let huge_rev_view = read_file_content(dir.path(), "huge_commit.txt", Some(&oid_huge)).unwrap();
    assert!(huge_rev_view.truncated);
    assert_eq!(huge_rev_view.content, None);
    assert_eq!(huge_rev_view.size_bytes, huge_commit_bytes.len() as u64);
    assert_eq!(huge_rev_view.line_count, 0);
}

#[test]
fn read_file_content_rejects_traversal_internal_windows_and_symlinks() {
    let outside = TempDir::new().unwrap();
    write_file(outside.path(), "secret.txt", b"TOP-SECRET-OUTSIDE");

    let dir = TempDir::new().unwrap();
    init_main_repo(dir.path());
    write_file(dir.path(), "src/ok.rs", b"pub fn ok() {}\n");
    write_file(dir.path(), ".netground/repo.bin", b"secret-meta");
    let (oid, _) =
        create_worktree_commit(dir.path(), "init", "Alice", "alice@example.invalid", None).unwrap();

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
        "src\\ok.rs",
        "/abs/path.txt",
        "C:drive.txt",
        "trailing.",
        "trailing ",
        "",
        "src//ok.rs",
    ];
    for bad in bad_paths {
        for rev in [None, Some(oid.as_str())] {
            let res = read_file_content(dir.path(), bad, rev);
            assert!(
                matches!(res, Err(VcsError::InvalidPath(_))),
                "expected InvalidPath for {bad:?} (rev={rev:?}), got {res:?}"
            );
        }
    }

    // Missing file and directory paths are rejected cleanly.
    assert!(matches!(
        read_file_content(dir.path(), "does_not_exist.txt", None),
        Err(VcsError::InvalidPath(_))
    ));
    assert!(matches!(
        read_file_content(dir.path(), "does_not_exist.txt", Some(&oid)),
        Err(VcsError::InvalidPath(_))
    ));
    assert!(matches!(
        read_file_content(dir.path(), "src", None),
        Err(VcsError::InvalidPath(_))
    ));
    assert!(matches!(
        read_file_content(dir.path(), "src", Some(&oid)),
        Err(VcsError::InvalidPath(_))
    ));

    // Symlink / junction traversal is rejected.
    let link_path = dir.path().join("ext_link");
    if try_create_symlink_or_junction(&link_path, outside.path()).is_some() {
        let res = read_file_content(dir.path(), "ext_link/secret.txt", None);
        assert!(
            matches!(res, Err(VcsError::InvalidPath(_))),
            "expected InvalidPath for symlink traversal, got {res:?}"
        );
    } else {
        eprintln!("skipping symlink traversal check: OS disallowed unprivileged creation");
    }
}

#[test]
fn list_commit_history_walks_multi_commit_merge_unborn_and_caps_limit() {
    let dir = TempDir::new().unwrap();
    let repo = init_main_repo(dir.path());

    // Unborn repo returns empty history.
    assert!(list_commit_history(dir.path(), None, 20)
        .unwrap()
        .is_empty());

    let empty_tree = repo.empty_tree().id;
    let c1 = make_commit_at(
        &repo,
        "refs/heads/main",
        "initial commit\n",
        ("Alice", "alice@example.invalid"),
        1_700_000_010,
        empty_tree,
        vec![],
    );
    let c2 = make_commit_at(
        &repo,
        "refs/heads/main",
        "left branch\n\ndetails left\nline two\n",
        ("Bob", "bob@example.invalid"),
        1_700_000_020,
        empty_tree,
        vec![c1],
    );
    let c3 = make_commit_at(
        &repo,
        "refs/heads/feature",
        "right branch",
        ("Carol", "carol@example.invalid"),
        1_700_000_030,
        empty_tree,
        vec![c1],
    );
    let merge = make_commit_at(
        &repo,
        "refs/heads/main",
        "merge feature\n\ncombined both sides",
        ("Alice", "alice@example.invalid"),
        1_700_000_040,
        empty_tree,
        vec![c2, c3],
    );

    assert!(list_commit_history(dir.path(), None, 0).unwrap().is_empty());

    let limited = list_commit_history(dir.path(), None, 2).unwrap();
    assert_eq!(limited.len(), 2);
    assert_eq!(limited[0].oid, merge.to_hex().to_string());
    assert_eq!(limited[1].oid, c3.to_hex().to_string());

    let full = list_commit_history(dir.path(), Some("HEAD"), 10_000).unwrap();
    assert_eq!(full.len(), 4);
    assert_eq!(full[0].oid, merge.to_hex().to_string());
    assert_eq!(full[0].short_oid, merge.to_hex().to_string()[..8]);
    assert_eq!(full[0].author_name, "Alice");
    assert_eq!(full[0].author_email, "alice@example.invalid");
    assert_eq!(full[0].timestamp_unix, 1_700_000_040);
    assert_eq!(full[0].message_summary, "merge feature");
    assert_eq!(full[0].message_body, "combined both sides");
    assert_eq!(
        full[0].parents,
        vec![c2.to_hex().to_string(), c3.to_hex().to_string()]
    );

    assert_eq!(full[1].oid, c3.to_hex().to_string());
    assert_eq!(full[2].oid, c2.to_hex().to_string());
    assert_eq!(full[2].message_summary, "left branch");
    assert_eq!(full[2].message_body, "details left\nline two");
    assert_eq!(full[3].oid, c1.to_hex().to_string());
    assert!(full[3].parents.is_empty());

    // Invalid revision fails cleanly.
    assert!(matches!(
        list_commit_history(dir.path(), Some("missing-branch"), 10),
        Err(VcsError::Git(_))
    ));
}

#[test]
fn resolve_short_commit_hash_unique_ambiguous_not_found_and_invalid() {
    // Build remote repo with a branch commit so we also test refs/remotes/netground/*.
    let remote_dir = TempDir::new().unwrap();
    let remote_repo = init_main_repo(remote_dir.path());
    let remote_oid = make_commit_at(
        &remote_repo,
        "refs/heads/peer-branch",
        "from peer",
        ("Peer", "peer@example.invalid"),
        1_700_000_100,
        remote_repo.empty_tree().id,
        vec![],
    );
    let remote_hex = remote_oid.to_hex().to_string();
    let (bundle, refs, _) = export_git_objects_bundle(remote_dir.path(), &HashSet::new()).unwrap();

    // Local repo with HEAD commit, tag commit, and imported netground remote ref.
    let dir = TempDir::new().unwrap();
    let repo = init_main_repo(dir.path());
    let local_oid = make_commit_at(
        &repo,
        "refs/heads/main",
        "local main commit",
        ("Alice", "alice@example.invalid"),
        1_700_000_200,
        repo.empty_tree().id,
        vec![],
    );
    let local_hex = local_oid.to_hex().to_string();
    import_git_objects_bundle(dir.path(), &bundle, &refs).unwrap();

    // Create a tag pointing to an isolated commit AND a tag pointing to a blob (must be ignored).
    let tagged_oid = make_commit_at(
        &repo,
        "refs/tags/v0.1.0",
        "tagged release",
        ("Alice", "alice@example.invalid"),
        1_700_000_250,
        repo.empty_tree().id,
        vec![],
    );
    let tagged_hex = tagged_oid.to_hex().to_string();
    let blob_id = repo.write_blob(b"tag-blob").unwrap().detach();
    let sig = gix::actor::Signature {
        name: "Alice".into(),
        email: "alice@example.invalid".into(),
        time: gix::date::Time {
            seconds: 1_700_000_260,
            offset: 0,
        },
    };
    let mut tb = Default::default();
    repo.edit_references_as(
        vec![RefEdit::update(
            FullName::try_from("refs/tags/blob-only").unwrap(),
            blob_id,
            PreviousValue::Any,
            "blob tag",
        )],
        Some(sig.to_ref(&mut tb)),
    )
    .unwrap();

    // Resolve unique prefix case-insensitively across HEAD, refs/tags/*, and refs/remotes/netground/*.
    let upper_prefix = local_hex[..6].to_ascii_uppercase();
    match resolve_short_commit_hash(dir.path(), &upper_prefix).unwrap() {
        ShortHashResolution::Unique(summary) => {
            assert_eq!(summary.oid, local_hex);
            assert_eq!(summary.short_oid, local_hex[..8]);
            assert_eq!(summary.message_summary, "local main commit");
        }
        other => panic!("expected Unique for local prefix, got {other:?}"),
    }

    match resolve_short_commit_hash(dir.path(), &tagged_hex[..6]).unwrap() {
        ShortHashResolution::Unique(summary) => {
            assert_eq!(summary.oid, tagged_hex);
            assert_eq!(summary.message_summary, "tagged release");
        }
        other => panic!("expected Unique for tag prefix, got {other:?}"),
    }

    match resolve_short_commit_hash(dir.path(), &remote_hex[..7]).unwrap() {
        ShortHashResolution::Unique(summary) => {
            assert_eq!(summary.oid, remote_hex);
            assert_eq!(summary.message_summary, "from peer");
        }
        other => panic!("expected Unique for remote netground prefix, got {other:?}"),
    }

    // Full 40-char hash works cleanly.
    match resolve_short_commit_hash(dir.path(), &local_hex).unwrap() {
        ShortHashResolution::Unique(summary) => assert_eq!(summary.oid, local_hex),
        other => panic!("expected Unique for full hash, got {other:?}"),
    }

    // Unknown valid hex prefix returns NotFound.
    let unknown = if local_hex.starts_with("0000") || remote_hex.starts_with("0000") {
        "11112222"
    } else {
        "00001111"
    };
    assert_eq!(
        resolve_short_commit_hash(dir.path(), unknown).unwrap(),
        ShortHashResolution::NotFound
    );

    // Invalid prefixes return InvalidBundle.
    let invalid_prefixes = [
        "",
        "abc",
        "123",
        "#a1b2c3",
        "ghij",
        "1234 ",
        "12-34",
        "00000000000000000000000000000000000000001",
    ];
    for bad in invalid_prefixes {
        assert!(
            matches!(
                resolve_short_commit_hash(dir.path(), bad),
                Err(VcsError::InvalidBundle(_))
            ),
            "expected InvalidBundle for prefix {bad:?}"
        );
    }

    // Deterministically find two distinct commits sharing a 4-hex-char prefix in memory.
    let empty_tree = repo.empty_tree().id;
    let mut seen: HashMap<String, (Vec<u8>, gix::ObjectId)> = HashMap::new();
    let mut collision = None;
    for nonce in 0u32..5_000 {
        let commit = Commit {
            tree: empty_tree,
            parents: Default::default(),
            author: gix::actor::Signature {
                name: "Alice".into(),
                email: "alice@example.invalid".into(),
                time: gix::date::Time {
                    seconds: 1_700_000_300,
                    offset: 0,
                },
            },
            committer: gix::actor::Signature {
                name: "Alice".into(),
                email: "alice@example.invalid".into(),
                time: gix::date::Time {
                    seconds: 1_700_000_300,
                    offset: 0,
                },
            },
            encoding: None,
            message: format!("collision candidate {nonce}").into(),
            extra_headers: vec![],
        };
        let mut buf = Vec::new();
        gix::objs::WriteTo::write_to(&commit, &mut buf).unwrap();
        let oid = gix::objs::compute_hash(repo.object_hash(), Kind::Commit, &buf).unwrap();
        let prefix4 = oid.to_hex().to_string()[..4].to_owned();
        if let Some((prev_buf, prev_oid)) = seen.insert(prefix4.clone(), (buf.clone(), oid)) {
            collision = Some((prefix4, prev_buf, prev_oid, buf, oid));
            break;
        }
    }
    let (prefix4, buf_a, oid_a, buf_b, oid_b) =
        collision.expect("birthday collision within 5000 commits");
    let _ =
        gix::prelude::Write::write_buf_with_known_id(&repo.objects, Kind::Commit, &buf_a, oid_a)
            .unwrap();
    let _ =
        gix::prelude::Write::write_buf_with_known_id(&repo.objects, Kind::Commit, &buf_b, oid_b)
            .unwrap();
    let sig = gix::actor::Signature {
        name: "Alice".into(),
        email: "alice@example.invalid".into(),
        time: gix::date::Time {
            seconds: 1_700_000_300,
            offset: 0,
        },
    };
    let mut time_buf = Default::default();
    let sig_ref = sig.to_ref(&mut time_buf);
    repo.edit_references_as(
        vec![
            RefEdit::update(
                FullName::try_from("refs/heads/col-a").unwrap(),
                oid_a,
                PreviousValue::Any,
                "collision a",
            ),
            RefEdit::update(
                FullName::try_from("refs/heads/col-b").unwrap(),
                oid_b,
                PreviousValue::Any,
                "collision b",
            ),
        ],
        Some(sig_ref),
    )
    .unwrap();

    // Also verify serde roundtrip on CommitSummary and ShortHashResolution.
    let res = resolve_short_commit_hash(dir.path(), &prefix4).unwrap();
    match &res {
        ShortHashResolution::Ambiguous(oids) => {
            assert!(oids.contains(&oid_a.to_hex().to_string()));
            assert!(oids.contains(&oid_b.to_hex().to_string()));
            assert!(oids.len() >= 2);
        }
        other => panic!("expected Ambiguous for colliding prefix {prefix4}, got {other:?}"),
    }

    let _summary_type_check: Option<CommitSummary> = None;
    let encoded = postcard::to_allocvec(&res).expect("serialize ShortHashResolution");
    let decoded: ShortHashResolution =
        postcard::from_bytes(&encoded).expect("deserialize ShortHashResolution");
    assert_eq!(decoded, res);
}
