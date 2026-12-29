use ng_core::{AllowAllGate, MemoryVault};
use ng_crypto::{CodeHistoryPolicy, RepoPolicy, SocialHistoryPolicy};
use ng_desktop::DesktopBackend;
use ng_server::{build_router, ServerConfig};
use std::sync::Arc;
use tempfile::TempDir;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn local_signed_heads_distinguish_pending_shared_and_conflicting_work() {
    for hosted in [false, true] {
        let temp = TempDir::new().unwrap();
        let root = temp.path();
        let backend = DesktopBackend::new(
            root.join("data"),
            Arc::new(MemoryVault::new()),
            Arc::new(AllowAllGate),
        )
        .with_p2p_loopback();
        let path = root.join("project");
        std::fs::create_dir_all(&path).unwrap();
        let policy = RepoPolicy {
            social_history: SocialHistoryPolicy::Full,
            code_history: CodeHistoryPolicy::Full,
            strict_human_presence: false,
        };
        let mut server = None;
        let project = if hosted {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let router = build_router(ServerConfig {
                bind_addr: addr,
                db_url: format!("sqlite://{}", root.join("db.sqlite").display()),
                blob_dir: root.join("blobs"),
                registration_invite_code: None,
            })
            .await
            .unwrap();
            server = Some(tokio::spawn(async move {
                axum::serve(listener, router).await.unwrap()
            }));
            backend
                .init_identity(&format!("http://{addr}"), None)
                .await
                .unwrap();
            backend.init_repo(&path, "Sync", policy).await.unwrap()
        } else {
            backend.init_identity_p2p().await.unwrap();
            backend.init_repo_p2p(&path, "Sync", policy).await.unwrap()
        };
        let id = project.repo_id;
        let file = path.join("work.txt");
        let status =
            || async { serde_json::to_value(backend.project_status(id).await.unwrap()).unwrap() };
        assert_eq!(status().await["sync_state"], "empty");
        std::fs::write(&file, "one").unwrap();
        let base = backend
            .save_project_changes(id, "one", "Tester", "test@localhost")
            .await
            .unwrap();
        assert_eq!(status().await["sync_state"], "pending");
        backend
            .send_review_comment(
                id,
                base.clone(),
                "work.txt".into(),
                1,
                1,
                "please check".into(),
                ng_social::ReviewStatus::ChangesRequested,
            )
            .await
            .unwrap();
        let load_review = || async {
            backend
                .read_channel_messages(id, Some("genel"))
                .await
                .unwrap()
                .into_iter()
                .find(|m| m.kind == "review_comment")
                .unwrap()
        };
        let review = load_review().await;
        assert_eq!(review.commit_oid.as_deref(), Some(base.as_str()));
        assert!(backend
            .set_message_mark(id, "genel", &review.message_id, "pin", true)
            .await
            .is_err());
        for enabled in [true, false] {
            backend
                .set_message_mark(id, "genel", &review.message_id, "resolved", enabled)
                .await
                .unwrap();
            assert_eq!(
                serde_json::to_value(load_review().await).unwrap()["marks"]["resolved"],
                enabled
            );
        }
        let main = status().await["head_branch"].as_str().unwrap().to_string();
        for bad in [
            "../evil",
            "HEAD",
            "a..b",
            "-x",
            "A.lock",
            "foo:bar",
            "a\\b",
            "NUL",
            "foo/aux.md",
            "com1",
            "a/.git/b",
            "foo./bar",
        ] {
            assert!(
                backend
                    .switch_branch(id, &main, &base, bad, None)
                    .await
                    .is_err(),
                "{bad}"
            );
        }
        backend
            .switch_branch(id, &main, &base, "feature/one", None)
            .await
            .unwrap();
        assert_eq!(status().await["head_branch"], "feature/one");
        assert!(backend
            .switch_branch(id, "feature/one", &base, &main, None)
            .await
            .is_err());
        std::fs::write(&file, "feature").unwrap();
        assert!(backend
            .switch_branch(id, "feature/one", &base, &main, Some(&base))
            .await
            .is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "feature");
        let feature = backend
            .save_project_changes(id, "feature", "Tester", "test@localhost")
            .await
            .unwrap();
        let diff = backend
            .get_repo_diff(id, Some(&base), Some(&feature))
            .unwrap();
        assert!(diff.contains("+feature") && diff.contains("-one"), "{diff}");
        for name in [".git/index.lock", ".git/index", "new.txt"] {
            let extra = path.join(name);
            assert!(!extra.exists());
            std::fs::write(&extra, "keep").unwrap();
            assert!(backend
                .switch_branch(id, "feature/one", &feature, &main, Some(&base))
                .await
                .is_err());
            assert_eq!(std::fs::read_to_string(&extra).unwrap(), "keep");
            std::fs::remove_file(extra).unwrap();
        }
        assert!(backend
            .switch_branch(id, "feature/one", &base, &main, Some(&base))
            .await
            .is_err());
        assert!(backend
            .switch_branch(id, "feature/one", &feature, &main, Some(&feature))
            .await
            .is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "feature");
        backend
            .switch_branch(id, "feature/one", &feature, &main, Some(&base))
            .await
            .unwrap();
        let current = status().await;
        assert_eq!(current["head_branch"], main);
        assert_eq!(current["branches"]["feature/one"], feature);
        assert_eq!(current["head_oid"], base);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "one");
        assert!(backend
            .get_repo_diff(id, Some(&base), Some(&feature))
            .unwrap()
            .contains("+feature"));
        std::fs::write(&file, "two").unwrap();
        let next = backend
            .save_project_changes(id, "two", "Tester", "test@localhost")
            .await
            .unwrap();
        backend
            .publish_saved_changes(id, &next, None)
            .await
            .unwrap();
        assert_eq!(status().await["sync_state"], "shared");
        let target = ng_vcs::read_head_branch_ref(&path).unwrap().unwrap();
        let ref_path = path.join(".git").join(target);
        let reference = std::fs::read(&ref_path).unwrap();
        std::fs::write(&ref_path, format!("{base}\n")).unwrap();
        assert_eq!(status().await["sync_state"], "blocked");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "two");
        std::fs::write(&file, "one").unwrap();
        assert_eq!(status().await["sync_state"], "incoming");
        std::fs::write(&file, "fork").unwrap();
        let (fork, _) =
            ng_vcs::create_worktree_commit(&path, "fork", "Tester", "test@localhost", None)
                .unwrap();
        assert_eq!(status().await["sync_state"], "diverged");
        assert_eq!(status().await["head_oid"], fork);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "fork");
        std::fs::write(&ref_path, reference).unwrap();
        if let Some(server) = server {
            server.abort()
        } else {
            backend.shutdown_p2p().await.unwrap()
        }
    }
}
