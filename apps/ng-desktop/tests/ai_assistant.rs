use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use axum::{Json, Router};
use ng_desktop::{
    AiAssistant, AiContextPreview, AiEndpointConfig, AiProviderKind, AiResponse, AiTaskMode,
    DesktopError, MAX_AI_CONTEXT_BYTES,
};
use ng_vcs::create_worktree_commit;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

fn init_repo(dir: &Path) {
    gix::init(dir).expect("init git repo");
    std::fs::write(dir.join(".git").join("HEAD"), "ref: refs/heads/main\n")
        .expect("write unborn HEAD");
}

fn write_repo_file(root: &Path, rel: &str, bytes: &[u8]) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        std::fs::create_dir_all(parent).expect("create parent dirs");
    }
    std::fs::write(full, bytes).expect("write file");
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

#[derive(Clone, Default)]
struct MockAiState {
    hits: Arc<AtomicUsize>,
    captured_bodies: Arc<Mutex<Vec<Value>>>,
    captured_auth_headers: Arc<Mutex<Vec<Option<String>>>>,
    response_mode: Arc<Mutex<MockResponseMode>>,
}

#[derive(Clone)]
enum MockResponseMode {
    OllamaOk { model: String, content: String },
    OpenAiOk { model: String, content: String },
    OversizedBody { size_bytes: usize },
}

impl Default for MockResponseMode {
    fn default() -> Self {
        Self::OllamaOk {
            model: "qwen2.5-coder:7b".to_owned(),
            content: "ok".to_owned(),
        }
    }
}

struct MockAiServer {
    addr: std::net::SocketAddr,
    state: MockAiState,
    handle: JoinHandle<()>,
}

impl MockAiServer {
    async fn start(mode: MockResponseMode) -> Self {
        let state = MockAiState {
            hits: Arc::new(AtomicUsize::new(0)),
            captured_bodies: Arc::new(Mutex::new(Vec::new())),
            captured_auth_headers: Arc::new(Mutex::new(Vec::new())),
            response_mode: Arc::new(Mutex::new(mode)),
        };

        let app = Router::new()
            .route("/api/chat", post(handle_ai_request))
            .route("/v1/chat/completions", post(handle_ai_request))
            .with_state(state.clone());

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback mock");
        let addr = listener.local_addr().expect("local addr");
        let handle = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            addr,
            state,
            handle,
        }
    }

    fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn hits(&self) -> usize {
        self.state.hits.load(Ordering::SeqCst)
    }
}

impl Drop for MockAiServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn handle_ai_request(
    State(state): State<MockAiState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, String) {
    state.hits.fetch_add(1, Ordering::SeqCst);
    let auth = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    state.captured_auth_headers.lock().unwrap().push(auth);
    state.captured_bodies.lock().unwrap().push(body);

    let mode = state.response_mode.lock().unwrap().clone();
    match mode {
        MockResponseMode::OllamaOk { model, content } => (
            StatusCode::OK,
            json!({
                "model": model,
                "message": {
                    "role": "assistant",
                    "content": content
                },
                "done": true
            })
            .to_string(),
        ),
        MockResponseMode::OpenAiOk { model, content } => (
            StatusCode::OK,
            json!({
                "id": "chatcmpl-test",
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "message": {
                            "role": "assistant",
                            "content": content
                        },
                        "finish_reason": "stop"
                    }
                ]
            })
            .to_string(),
        ),
        MockResponseMode::OversizedBody { size_bytes } => {
            let big = "a".repeat(size_bytes);
            (
                StatusCode::OK,
                json!({
                    "model": "qwen",
                    "message": {
                        "role": "assistant",
                        "content": big
                    }
                })
                .to_string(),
            )
        }
    }
}

#[tokio::test]
async fn rejects_forbidden_paths_binary_and_oversized_context_before_any_http_call() {
    let parent = TempDir::new().expect("parent tempdir");
    std::fs::write(parent.path().join("outside_secret.txt"), b"OUTSIDE_SECRET").unwrap();
    let outside_dir = parent.path().join("outside_dir");
    std::fs::create_dir_all(&outside_dir).unwrap();
    std::fs::write(outside_dir.join("leak.txt"), b"SYMLINK_SECRET").unwrap();

    let repo_dir = parent.path().join("repo");
    std::fs::create_dir_all(&repo_dir).unwrap();
    init_repo(&repo_dir);

    write_repo_file(&repo_dir, "src/lib.rs", b"pub fn ok() -> i32 { 42 }\n");
    write_repo_file(&repo_dir, ".netground/repo.bin", b"internal-vault-blob");
    write_repo_file(
        &repo_dir,
        "assets/logo.bin",
        b"\x89PNG\r\n\x1a\n\x00\x00\x00",
    );
    write_repo_file(
        &repo_dir,
        "big_single.txt",
        &vec![b'x'; MAX_AI_CONTEXT_BYTES + 1],
    );
    write_repo_file(&repo_dir, "half_a.txt", &vec![b'a'; 140 * 1024]);
    write_repo_file(&repo_dir, "half_b.txt", &vec![b'b'; 140 * 1024]);
    create_worktree_commit(&repo_dir, "init", "Alice", "alice@example.com", None).unwrap();

    let linked = try_create_symlink_or_junction(&repo_dir.join("linked_outside"), &outside_dir);

    let mock = MockAiServer::start(MockResponseMode::default()).await;
    let config = AiEndpointConfig {
        provider: AiProviderKind::Ollama,
        base_url: mock.base_url(),
        model: "qwen2.5-coder:7b".to_owned(),
        api_key: None,
    };

    let forbidden_cases: Vec<Vec<String>> = vec![
        vec![".git/config".to_owned()],
        vec![".netground/repo.bin".to_owned()],
        vec!["../outside_secret.txt".to_owned()],
        vec!["assets/logo.bin".to_owned()],
        vec!["big_single.txt".to_owned()],
        vec!["half_a.txt".to_owned(), "half_b.txt".to_owned()],
    ];

    for paths in forbidden_cases {
        let preview_err = AiAssistant::build_context_preview(&repo_dir, "demo", &paths, false)
            .expect_err("preview must reject forbidden/binary/oversized path");
        assert!(
            matches!(
                preview_err,
                DesktopError::Vcs(_) | DesktopError::InvalidArgument(_)
            ),
            "unexpected error variant for {paths:?}: {preview_err}"
        );

        let run_err = AiAssistant::run_assistant(
            &config,
            &repo_dir,
            "demo",
            &paths,
            false,
            AiTaskMode::CodeReview,
            "Review this",
        )
        .await
        .expect_err("run_assistant must reject before HTTP");
        assert!(
            matches!(
                run_err,
                DesktopError::Vcs(_) | DesktopError::InvalidArgument(_)
            ),
            "unexpected error variant for {paths:?}: {run_err}"
        );
    }

    if linked.is_some() {
        let link_paths = vec!["linked_outside/leak.txt".to_owned()];
        assert!(AiAssistant::build_context_preview(&repo_dir, "demo", &link_paths, false).is_err());
        assert!(AiAssistant::run_assistant(
            &config,
            &repo_dir,
            "demo",
            &link_paths,
            false,
            AiTaskMode::AskQuestion,
            "Read leak",
        )
        .await
        .is_err());
    }

    // Oversized context error message explicitly cites 256 KiB limit.
    let big_err = AiAssistant::build_context_preview(
        &repo_dir,
        "demo",
        &["big_single.txt".to_owned()],
        false,
    )
    .unwrap_err();
    assert!(
        matches!(big_err, DesktopError::InvalidArgument(ref msg) if msg.contains("256 KiB")),
        "expected 256 KiB InvalidArgument error, got: {big_err}"
    );

    // CRITICAL: zero outbound HTTP requests were attempted!
    assert_eq!(mock.hits(), 0);
}

#[test]
fn deduplicates_normalized_paths_and_includes_diff_in_preview() {
    let dir = TempDir::new().unwrap();
    init_repo(dir.path());
    let src_bytes = b"pub fn hello() -> &'static str { \"hi\" }\n";
    write_repo_file(dir.path(), "src/lib.rs", src_bytes);
    create_worktree_commit(dir.path(), "init", "Alice", "alice@example.com", None).unwrap();

    // Modify file so worktree diff is non-empty.
    let updated_bytes = b"pub fn hello() -> &'static str { \"hello world\" }\n";
    write_repo_file(dir.path(), "src/lib.rs", updated_bytes);

    let paths = vec!["src/lib.rs".to_owned(), "src/lib.rs".to_owned()];
    let preview: AiContextPreview =
        AiAssistant::build_context_preview(dir.path(), "demo-repo", &paths, true).unwrap();

    assert_eq!(preview.repo_name, "demo-repo");
    assert_eq!(preview.files.len(), 1);
    assert_eq!(preview.files[0].path, "src/lib.rs");
    assert_eq!(preview.files[0].bytes, updated_bytes.len());
    assert_eq!(preview.files[0].line_count, 1);
    assert!(preview.include_diff);
    assert!(preview.diff_bytes > 0);
    assert_eq!(
        preview.total_bytes,
        updated_bytes.len() + preview.diff_bytes
    );

    // Unsafe path variants (`.`, `\`) are rejected by ng-vcs boundary rules.
    assert!(AiAssistant::build_context_preview(
        dir.path(),
        "demo-repo",
        &["./src/lib.rs".to_owned()],
        false
    )
    .is_err());
    assert!(AiAssistant::build_context_preview(
        dir.path(),
        "demo-repo",
        &["src\\lib.rs".to_owned()],
        false
    )
    .is_err());
}

#[tokio::test]
async fn ollama_mock_receives_only_selected_files_and_returns_response() {
    let dir = TempDir::new().unwrap();
    init_repo(dir.path());
    write_repo_file(
        dir.path(),
        "src/lib.rs",
        b"pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
    );
    write_repo_file(
        dir.path(),
        "src/unselected_secret.rs",
        b"pub const SECRET: &str = \"TOP_SECRET_UNSELECTED_TOKEN\";\n",
    );
    create_worktree_commit(dir.path(), "init", "Alice", "alice@example.com", None).unwrap();

    let mock = MockAiServer::start(MockResponseMode::OllamaOk {
        model: "qwen2.5-coder:7b".to_owned(),
        content: "Code looks sound and pure.".to_owned(),
    })
    .await;

    let config = AiEndpointConfig {
        provider: AiProviderKind::Ollama,
        base_url: mock.base_url(),
        model: "qwen2.5-coder:7b".to_owned(),
        api_key: None,
    };

    let response: AiResponse = AiAssistant::run_assistant(
        &config,
        dir.path(),
        "netground-demo",
        &["src/lib.rs".to_owned()],
        false,
        AiTaskMode::CodeReview,
        "Check arithmetic",
    )
    .await
    .expect("ollama run_assistant succeeds");

    assert_eq!(response.reply, "Code looks sound and pure.");
    assert_eq!(response.model, "qwen2.5-coder:7b");
    assert_eq!(response.preview.files.len(), 1);
    assert_eq!(response.preview.files[0].path, "src/lib.rs");
    assert_eq!(mock.hits(), 1);

    let bodies = mock.state.captured_bodies.lock().unwrap();
    assert_eq!(bodies.len(), 1);
    let req_json = &bodies[0];
    assert_eq!(req_json["model"], "qwen2.5-coder:7b");
    assert_eq!(req_json["stream"], false);
    let serialized = req_json.to_string();
    assert!(serialized.contains("a + b"));
    assert!(serialized.contains("Check arithmetic"));
    assert!(
        !serialized.contains("TOP_SECRET_UNSELECTED_TOKEN"),
        "unselected repo file must NEVER be sent to AI endpoint"
    );
    assert!(
        !serialized.contains("unselected_secret.rs"),
        "unselected repo filename must NEVER be sent to AI endpoint"
    );
}

#[tokio::test]
async fn openai_compatible_verifies_bearer_handles_v1_draft_mode_and_redacts_debug() {
    let dir = TempDir::new().unwrap();
    init_repo(dir.path());
    write_repo_file(
        dir.path(),
        "src/main.rs",
        b"fn main() { println!(\"v1\"); }\n",
    );
    let (head_oid, _) =
        create_worktree_commit(dir.path(), "init", "Alice", "alice@example.com", None).unwrap();

    // Uncommitted worktree change for diff + draft mode.
    let modified_content = b"fn main() { println!(\"v2\"); }\n";
    write_repo_file(dir.path(), "src/main.rs", modified_content);

    let mock = MockAiServer::start(MockResponseMode::OpenAiOk {
        model: "gpt-4o-mini".to_owned(),
        content: "Commit: feat: update greeting\nPing: knk güncelledim, v2 çıktı!".to_owned(),
    })
    .await;

    let secret_key = "sk-byok-secret-test-999";
    let config = AiEndpointConfig {
        provider: AiProviderKind::OpenAiCompatible,
        // Deliberately test /v1 suffix to ensure no double /v1/v1 path!
        base_url: format!("{}/v1", mock.base_url()),
        model: "gpt-4o-mini".to_owned(),
        api_key: Some(Zeroizing::new(secret_key.to_owned())),
    };

    let debug_str = format!("{config:?}");
    assert!(
        !debug_str.contains(secret_key),
        "AiEndpointConfig Debug must redact api_key: {debug_str}"
    );
    assert!(debug_str.contains("REDACTED"));

    let response = AiAssistant::run_assistant(
        &config,
        dir.path(),
        "netground-demo",
        &["src/main.rs".to_owned()],
        true,
        AiTaskMode::DraftCommitAndPing,
        "Draft commit and Turkish ping",
    )
    .await
    .expect("openai-compatible run_assistant succeeds");

    assert!(response.reply.contains("knk güncelledim"));
    assert_eq!(response.model, "gpt-4o-mini");
    assert!(response.preview.include_diff);
    assert!(response.preview.diff_bytes > 0);
    assert_eq!(mock.hits(), 1);

    let auths = mock.state.captured_auth_headers.lock().unwrap();
    assert_eq!(auths.as_slice(), &[Some(format!("Bearer {secret_key}"))]);

    // Strictly read-only: disk file and git HEAD must be untouched!
    assert_eq!(
        std::fs::read(dir.path().join("src/main.rs")).unwrap(),
        modified_content
    );
    let head_after = ng_vcs::list_commit_history(dir.path(), None, 5).unwrap();
    assert_eq!(head_after.len(), 1);
    assert_eq!(head_after[0].oid, head_oid);
}

#[tokio::test]
async fn rejects_oversized_http_response_and_invalid_inputs() {
    let dir = TempDir::new().unwrap();
    init_repo(dir.path());
    write_repo_file(dir.path(), "src/lib.rs", b"pub fn x() {}\n");
    create_worktree_commit(dir.path(), "init", "Alice", "alice@example.com", None).unwrap();

    // 1. Oversized HTTP response (> 2 MiB) must be rejected cleanly.
    let oversized_mock = MockAiServer::start(MockResponseMode::OversizedBody {
        size_bytes: 2 * 1024 * 1024 + 4096,
    })
    .await;
    let config = AiEndpointConfig {
        provider: AiProviderKind::Ollama,
        base_url: oversized_mock.base_url(),
        model: "qwen2.5-coder:7b".to_owned(),
        api_key: None,
    };
    let err = AiAssistant::run_assistant(
        &config,
        dir.path(),
        "demo",
        &["src/lib.rs".to_owned()],
        false,
        AiTaskMode::AskQuestion,
        "Explain x",
    )
    .await
    .expect_err("oversized >2 MiB response must fail");
    assert!(err.to_string().contains("2097152") || err.to_string().contains("limit"));
    assert_eq!(oversized_mock.hits(), 1);

    // 2. Invalid base_url, remote plaintext http://, empty model, empty/oversized prompt never hit server.
    let hit_check_mock = MockAiServer::start(MockResponseMode::default()).await;
    let bad_configs = [
        AiEndpointConfig {
            provider: AiProviderKind::OpenAiCompatible,
            base_url: "http://example.com/v1".to_owned(),
            model: "gpt-4o".to_owned(),
            api_key: Some(Zeroizing::new("sk-test".to_owned())),
        },
        AiEndpointConfig {
            provider: AiProviderKind::Ollama,
            base_url: "http://127.0.0.1:11434 bad".to_owned(),
            model: "qwen".to_owned(),
            api_key: None,
        },
        AiEndpointConfig {
            provider: AiProviderKind::Ollama,
            base_url: "ftp://127.0.0.1:11434".to_owned(),
            model: "qwen".to_owned(),
            api_key: None,
        },
        AiEndpointConfig {
            provider: AiProviderKind::Ollama,
            base_url: hit_check_mock.base_url(),
            model: "   ".to_owned(),
            api_key: None,
        },
    ];

    for bad_cfg in &bad_configs {
        assert!(AiAssistant::run_assistant(
            bad_cfg,
            dir.path(),
            "demo",
            &["src/lib.rs".to_owned()],
            false,
            AiTaskMode::AskQuestion,
            "Hello",
        )
        .await
        .is_err());
    }

    let good_cfg = AiEndpointConfig {
        provider: AiProviderKind::Ollama,
        base_url: hit_check_mock.base_url(),
        model: "qwen".to_owned(),
        api_key: None,
    };
    assert!(AiAssistant::run_assistant(
        &good_cfg,
        dir.path(),
        "demo",
        &["src/lib.rs".to_owned()],
        false,
        AiTaskMode::AskQuestion,
        "   ",
    )
    .await
    .is_err());

    let huge_prompt = "p".repeat(32 * 1024 + 1);
    assert!(AiAssistant::run_assistant(
        &good_cfg,
        dir.path(),
        "demo",
        &["src/lib.rs".to_owned()],
        false,
        AiTaskMode::AskQuestion,
        &huge_prompt,
    )
    .await
    .is_err());

    assert_eq!(hit_check_mock.hits(), 0);
}
