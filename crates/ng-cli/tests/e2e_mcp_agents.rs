use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::Parser;
use gix::objs::tree::EntryKind;
use ng_cli::{execute_cli, Cli, CliContext};
use ng_core::{AllowAllGate, DenyAllGate, HumanApprovalGate, MemoryVault, SecretVault as _};
use ng_mcp::{
    build_http_mcp_router, serve_stdio, AuditDecision, AuditEntry, EncryptedAuditLog,
    HttpMcpConfig, McpPolicyStore, McpRouter,
};
use ng_server::{build_router, ServerConfig};
use ng_sync::{HttpWsTransport, SyncTransport as _};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use uuid::Uuid;

const EXPECTED_V1_TOOLS: &[&str] = &[
    "netground_repo_list",
    "netground_repo_status",
    "netground_repo_diff",
    "netground_team_feed",
    "netground_fetch_updates",
    "netground_backup_list",
    "netground_draft_commit",
    "netground_commit_and_push",
    "netground_send_ping",
    "netground_backup_create",
];

const SERVER_FORBIDDEN_PLAINTEXTS: &[&str] = &[
    "AjanProjesi",
    "app.rs",
    "pub fn api() -> u32 { 42 }",
    "claude test commit",
    "knk claude ile testi ekledim",
    "knk api katmanini aciyorum",
];

const AUDIT_FORBIDDEN_PLAINTEXTS: &[&str] = &[
    "AjanProjesi",
    "knk claude ile testi ekledim",
    "knk api katmanini aciyorum",
];

async fn spawn_server() -> (SocketAddr, TempDir, tokio::task::JoinHandle<()>) {
    let tmp = TempDir::new().expect("server tempdir");
    let db_path = tmp.path().join("server.sqlite");
    let db_url = format!("sqlite://{}?mode=rwc", db_path.display());
    let blob_dir = tmp.path().join("blobs");
    let config = ServerConfig {
        bind_addr: "127.0.0.1:0".parse().unwrap(),
        db_url,
        blob_dir,
        registration_invite_code: None,
    };
    let router = build_router(config).await.expect("build_router");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, router).await;
    });
    (addr, tmp, handle)
}

async fn run_cli(ctx: &CliContext, args: &[&str]) -> String {
    let cli = Cli::try_parse_from(args).unwrap_or_else(|e| panic!("failed to parse {args:?}: {e}"));
    execute_cli(cli, ctx)
        .await
        .unwrap_or_else(|e| panic!("CLI command {args:?} failed: {e}"))
}

async fn run_cli_err(ctx: &CliContext, args: &[&str]) -> String {
    let cli = Cli::try_parse_from(args).unwrap_or_else(|e| panic!("failed to parse {args:?}: {e}"));
    execute_cli(cli, ctx)
        .await
        .expect_err(&format!("expected CLI command {args:?} to fail"))
        .to_string()
}

fn commit_file_on_branch(
    repo_path: &Path,
    branch_name: &str,
    rel_path: &str,
    content: &[u8],
    message: &str,
    parent: Option<gix::ObjectId>,
) -> gix::ObjectId {
    let repo = gix::open(repo_path).expect("open git repo");
    let base_tree = match parent {
        Some(pid) => repo.find_commit(pid).unwrap().tree().unwrap(),
        None => repo.empty_tree(),
    };
    let mut editor = base_tree.edit().unwrap();
    let blob_id = repo.write_blob(content).unwrap().detach();
    editor.upsert(rel_path, EntryKind::Blob, blob_id).unwrap();
    let tree_id = editor.write().unwrap().detach();

    let sig = gix::actor::Signature {
        name: "Developer".into(),
        email: "dev@netground.invalid".into(),
        time: gix::date::Time {
            seconds: 1_766_600_000,
            offset: 0,
        },
    };
    let mut time_buf = Default::default();
    let sig_ref = sig.to_ref(&mut time_buf);
    let parents: Vec<gix::ObjectId> = parent.into_iter().collect();
    let branch_ref = format!("refs/heads/{branch_name}");
    let oid = repo
        .commit_as(
            sig_ref,
            sig_ref,
            branch_ref.as_str(),
            message,
            tree_id,
            parents,
        )
        .unwrap()
        .detach();

    let git_dir = if repo_path.join(".git").is_dir() {
        repo_path.join(".git")
    } else {
        repo_path.to_path_buf()
    };
    std::fs::write(git_dir.join("HEAD"), format!("ref: {branch_ref}\n")).unwrap();

    let full = repo_path.join(rel_path);
    if let Some(p) = full.parent() {
        std::fs::create_dir_all(p).unwrap();
    }
    std::fs::write(full, content).unwrap();
    oid
}

fn read_branch_head_oid(repo_path: &Path, branch_name: &str) -> gix::ObjectId {
    let repo = gix::open(repo_path).expect("open git repo");
    let mut reference = repo
        .find_reference(&format!("refs/heads/{branch_name}"))
        .expect("find branch ref");
    reference.peel_to_id().expect("peel branch ref").detach()
}

fn extract_field<'a>(output: &'a str, key: &str) -> &'a str {
    let prefix = format!("{key}: ");
    output
        .lines()
        .find_map(|line| line.trim().strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("missing field '{prefix}' in output:\n{output}"))
}

fn collect_files_recursive(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read_dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        if path.is_dir() {
            collect_files_recursive(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

async fn build_authenticated_router(
    base_url: &str,
    data_dir: &Path,
    vault: Arc<MemoryVault>,
    gate: Arc<dyn HumanApprovalGate>,
) -> Arc<McpRouter<HttpWsTransport>> {
    let root_public = vault.load_root_public().unwrap().expect("root_public");
    let device = vault.load_device_identity().unwrap().expect("device");
    let transport = HttpWsTransport::new(base_url);
    transport
        .authenticate(root_public.pubkey_hash(), &device.signing)
        .await
        .expect("authenticate transport");
    let policy = Arc::new(McpPolicyStore::new(data_dir));
    let audit = Arc::new(EncryptedAuditLog::from_device(data_dir, &device));
    Arc::new(McpRouter::new(
        transport, vault, data_dir, policy, audit, gate,
    ))
}

async fn drive_stdio_session(
    router: Arc<McpRouter<HttpWsTransport>>,
    agent_id: &str,
    requests: &[Value],
) -> Vec<Value> {
    let mut input = String::new();
    for req in requests {
        input.push_str(&serde_json::to_string(req).unwrap());
        input.push('\n');
    }
    let reader = tokio::io::BufReader::new(std::io::Cursor::new(input.into_bytes()));
    let mut output = Vec::new();
    serve_stdio(router, agent_id.to_owned(), reader, &mut output)
        .await
        .expect("serve_stdio");
    let text = String::from_utf8(output).expect("stdio output must be valid UTF-8");
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("each line must be JSON-RPC"))
        .collect()
}

async fn http_post_mcp(addr: SocketAddr, bearer: Option<&str>, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect mcp http");
    let auth_header = match bearer {
        Some(token) => format!("Authorization: Bearer {token}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{auth_header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(req.as_bytes()).await.expect("write http");
    stream.flush().await.expect("flush http");

    let mut raw = String::new();
    stream.read_to_string(&mut raw).await.expect("read http");
    let (head, resp_body) = raw.split_once("\r\n\r\n").expect("valid HTTP response");
    let status_line = head.lines().next().expect("HTTP status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("HTTP status code")
        .parse()
        .expect("numeric status code");
    (status, resp_body.to_owned())
}

#[tokio::test]
async fn mcp_agent_reads_diff_and_feed_and_pushes_only_with_human_approval_while_server_and_audit_stay_encrypted(
) {
    // 1. Launch live ng-server (temp SQLite + blobs), Alice & Bob initialize identities.
    let (server_addr, server_tmp, server_handle) = spawn_server().await;
    let base_url = format!("http://{server_addr}");

    let work_tmp = TempDir::new().expect("work tempdir");
    let alice_data = work_tmp.path().join("alice-data");
    let bob_data = work_tmp.path().join("bob-data");
    let exchange_dir = work_tmp.path().join("exchange");
    std::fs::create_dir_all(&exchange_dir).unwrap();

    let bob_bundle = exchange_dir.join("bob.bundle.json");
    let alice_repo = work_tmp.path().join("alice-repo");
    let bob_repo = work_tmp.path().join("bob-repo");

    let alice_vault = Arc::new(MemoryVault::new());
    let alice_ctx = CliContext {
        default_data_dir: alice_data.clone(),
        vault: alice_vault.clone(),
        approval_gate: Arc::new(AllowAllGate),
        passphrase_provider: None,
    };
    let bob_ctx = CliContext {
        default_data_dir: bob_data,
        vault: Arc::new(MemoryVault::new()),
        approval_gate: Arc::new(AllowAllGate),
        passphrase_provider: None,
    };

    run_cli(
        &alice_ctx,
        &["ng", "identity", "init", "--server", &base_url],
    )
    .await;
    run_cli(&bob_ctx, &["ng", "identity", "init", "--server", &base_url]).await;
    run_cli(
        &bob_ctx,
        &[
            "ng",
            "identity",
            "export-bundle",
            "--out",
            bob_bundle.to_str().unwrap(),
        ],
    )
    .await;

    // Alice creates "AjanProjesi" with strict_human_presence = false (default) and invites Bob.
    let repo_init_out = run_cli(
        &alice_ctx,
        &[
            "ng",
            "repo",
            "init",
            "AjanProjesi",
            "--path",
            alice_repo.to_str().unwrap(),
        ],
    )
    .await;
    let repo_id_str = extract_field(&repo_init_out, "repo_id").to_owned();
    let repo_id = Uuid::parse_str(&repo_id_str).expect("valid repo_id UUID");

    run_cli(
        &alice_ctx,
        &[
            "ng",
            "invite",
            bob_bundle.to_str().unwrap(),
            "--role",
            "member",
            "--path",
            alice_repo.to_str().unwrap(),
        ],
    )
    .await;

    // 2. Alice commits app.rs and pushes with ping "knk api katmanini aciyorum".
    let initial_app = "pub fn api() -> u32 { 1 }\n";
    let initial_commit = commit_file_on_branch(
        &alice_repo,
        "main",
        "app.rs",
        initial_app.as_bytes(),
        "initial api",
        None,
    );
    run_cli(
        &alice_ctx,
        &[
            "ng",
            "push",
            "-m",
            "knk api katmanini aciyorum",
            "--path",
            alice_repo.to_str().unwrap(),
        ],
    )
    .await;

    // Bob clones now so he can later pull Claude's approved commit.
    run_cli(
        &bob_ctx,
        &["ng", "clone", &repo_id_str, bob_repo.to_str().unwrap()],
    )
    .await;
    assert_eq!(
        std::fs::read_to_string(bob_repo.join("app.rs")).unwrap(),
        initial_app
    );

    let alice_transport = HttpWsTransport::new(&base_url);
    let alice_root = alice_vault.load_root_public().unwrap().unwrap();
    let alice_device = alice_vault.load_device_identity().unwrap().unwrap();
    alice_transport
        .authenticate(alice_root.pubkey_hash(), &alice_device.signing)
        .await
        .unwrap();
    let seq_before_agent = alice_transport
        .fetch_latest_manifest(repo_id)
        .await
        .unwrap()
        .expect("manifest exists after initial push")
        .seq;

    // 3. Alice grants claude write-guarded via CLI (plus verify path-based grant/revoke/list).
    let grant_out = run_cli(
        &alice_ctx,
        &[
            "ng",
            "mcp",
            "policy",
            "grant",
            "--agent",
            "claude",
            "--repo",
            &repo_id_str,
            "--tier",
            "write-guarded",
        ],
    )
    .await;
    assert!(grant_out.contains("claude"));
    assert!(grant_out.contains(&repo_id_str));
    assert!(grant_out.contains("write-guarded"));

    let list_out = run_cli(
        &alice_ctx,
        &["ng", "mcp", "policy", "list", "--agent", "claude"],
    )
    .await;
    assert!(list_out.contains("claude"));
    assert!(list_out.contains(&repo_id_str));
    assert!(list_out.contains("write-guarded"));

    // Grant and revoke full access using the tracked local path.
    let full_grant = run_cli(
        &alice_ctx,
        &[
            "ng",
            "mcp",
            "policy",
            "grant",
            "--agent",
            "temp-agent",
            "--repo",
            alice_repo.to_str().unwrap(),
            "--tier",
            "project-full",
        ],
    )
    .await;
    assert!(full_grant.contains("project-full"));
    let revoke_out = run_cli(
        &alice_ctx,
        &[
            "ng",
            "mcp",
            "policy",
            "revoke",
            "--agent",
            "temp-agent",
            "--repo",
            alice_repo.to_str().unwrap(),
        ],
    )
    .await;
    assert!(revoke_out.contains("revoked"));
    let empty_temp = run_cli(
        &alice_ctx,
        &["ng", "mcp", "policy", "list", "--agent", "temp-agent"],
    )
    .await;
    assert!(empty_temp.contains("no mcp policy grants"));

    // 4a. Edit app.rs and drive real JSON-RPC stdio session with DenyAllGate.
    let updated_app = "pub fn api() -> u32 { 42 }\n";
    std::fs::write(alice_repo.join("app.rs"), updated_app).unwrap();

    let deny_router = build_authenticated_router(
        &base_url,
        &alice_data,
        alice_vault.clone(),
        Arc::new(DenyAllGate),
    )
    .await;
    let deny_responses = drive_stdio_session(
        deny_router,
        "claude",
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "claude-test", "version": "1.0" } }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "netground_repo_diff",
                    "arguments": { "repo_id": repo_id_str }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "netground_team_feed",
                    "arguments": { "repo_id": repo_id_str }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "netground_commit_and_push",
                    "arguments": {
                        "repo_id": repo_id_str,
                        "commit_message": "claude test commit",
                        "ping_message": "knk claude ile testi ekledim"
                    }
                }
            }),
        ],
    )
    .await;

    // Notification must not emit a response -> exactly 5 JSON-RPC responses.
    assert_eq!(deny_responses.len(), 5, "responses: {deny_responses:#?}");
    assert_eq!(deny_responses[0]["result"]["protocolVersion"], "2025-03-26");

    let listed_tools: Vec<&str> = deny_responses[1]["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|t| t["name"].as_str().expect("tool name"))
        .collect();
    assert_eq!(listed_tools, EXPECTED_V1_TOOLS);

    let diff_text = deny_responses[2]["result"]["structuredContent"]["diff"]
        .as_str()
        .expect("diff string");
    assert!(diff_text.contains("pub fn api() -> u32 { 1 }"));
    assert!(diff_text.contains("pub fn api() -> u32 { 42 }"));

    let feed_json = &deny_responses[3]["result"]["structuredContent"];
    assert!(feed_json.to_string().contains("knk api katmanini aciyorum"));

    // Review Focus #2: even with strict_human_presence == false, DenyAllGate blocks commit+push!
    assert_eq!(deny_responses[4]["error"]["code"], -32002);
    assert!(deny_responses[4]["error"]["message"]
        .as_str()
        .unwrap()
        .to_lowercase()
        .contains("approval"));
    assert_eq!(read_branch_head_oid(&alice_repo, "main"), initial_commit);
    let seq_after_deny = alice_transport
        .fetch_latest_manifest(repo_id)
        .await
        .unwrap()
        .unwrap()
        .seq;
    assert_eq!(seq_after_deny, seq_before_agent);

    // 4b. Drive stdio session with AllowAllGate -> commit & push succeeds!
    let allow_router = build_authenticated_router(
        &base_url,
        &alice_data,
        alice_vault.clone(),
        Arc::new(AllowAllGate),
    )
    .await;
    let allow_responses = drive_stdio_session(
        allow_router.clone(),
        "claude",
        &[json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "netground_commit_and_push",
                "arguments": {
                    "repo_id": repo_id_str,
                    "commit_message": "claude test commit",
                    "ping_message": "knk claude ile testi ekledim"
                }
            }
        })],
    )
    .await;
    assert_eq!(allow_responses.len(), 1);
    let push_sc = &allow_responses[0]["result"]["structuredContent"];
    assert_eq!(push_sc["manifest_seq"], seq_before_agent + 1);
    assert!(push_sc["ping_seq"].as_u64().is_some());
    assert_ne!(read_branch_head_oid(&alice_repo, "main"), initial_commit);

    // 4c. Verify loopback HTTP `/mcp` endpoint against the same authenticated router.
    let (mcp_http_router, bearer_token) = build_http_mcp_router(
        allow_router,
        HttpMcpConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            agent_id: "claude".to_owned(),
        },
    )
    .expect("build_http_mcp_router");
    let mcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mcp_addr = mcp_listener.local_addr().unwrap();
    let mcp_handle = tokio::spawn(async move {
        let _ = axum::serve(mcp_listener, mcp_http_router).await;
    });

    let feed_req = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "netground_team_feed",
            "arguments": { "repo_id": repo_id_str }
        }
    })
    .to_string();
    let (unauth_status, _) = http_post_mcp(mcp_addr, None, &feed_req).await;
    assert_eq!(unauth_status, 401);

    let (ok_status, ok_body) =
        http_post_mcp(mcp_addr, Some(bearer_token.as_str()), &feed_req).await;
    assert_eq!(ok_status, 200);
    let http_json: Value = serde_json::from_str(&ok_body).expect("valid JSON-RPC over HTTP");
    assert!(http_json["result"]["structuredContent"]
        .to_string()
        .contains("knk claude ile testi ekledim"));
    mcp_handle.abort();

    // 5. Bob runs `ng pull` & `ng feed` -> receives Claude's approved commit & ping!
    run_cli(
        &bob_ctx,
        &["ng", "pull", "--path", bob_repo.to_str().unwrap()],
    )
    .await;
    assert_eq!(
        std::fs::read_to_string(bob_repo.join("app.rs")).unwrap(),
        updated_app
    );
    let bob_feed = run_cli(
        &bob_ctx,
        &["ng", "feed", "--path", bob_repo.to_str().unwrap()],
    )
    .await;
    assert!(bob_feed.contains("knk claude ile testi ekledim"));

    // 6. Alice runs `ng mcp audit` -> prints sanitized Allowed, DeniedByHuman, Approved.
    let audit_out = run_cli(&alice_ctx, &["ng", "mcp", "audit"]).await;
    assert!(audit_out.contains("Allowed"), "audit:\n{audit_out}");
    assert!(audit_out.contains("DeniedByHuman"), "audit:\n{audit_out}");
    assert!(audit_out.contains("Approved"), "audit:\n{audit_out}");

    let limited_audit = run_cli(&alice_ctx, &["ng", "mcp", "audit", "--limit", "2"]).await;
    assert_eq!(limited_audit.lines().count(), 2);

    // Review Focus #5: raw mcp_audit.log bytes must be non-empty & contain ZERO plaintext.
    let audit_log_path = alice_data.join("mcp_audit.log");
    let audit_raw = std::fs::read(&audit_log_path).expect("read mcp_audit.log");
    assert!(!audit_raw.is_empty(), "mcp_audit.log must be non-empty");
    for forbidden in AUDIT_FORBIDDEN_PLAINTEXTS {
        assert!(
            !contains_subsequence(&audit_raw, forbidden.as_bytes()),
            "AUDIT LEAK DETECTED: found {forbidden:?} in mcp_audit.log"
        );
    }

    // 7. Scan raw bytes of ng-server SQLite DB + WAL/SHM + every blob file.
    let mut server_files = Vec::new();
    collect_files_recursive(server_tmp.path(), &mut server_files);
    let server_sqlite_path = server_tmp.path().join("server.sqlite");
    let blobs_dir = server_tmp.path().join("blobs");
    let mut sqlite_seen = false;
    let mut blobs_seen = 0usize;

    for path in &server_files {
        let raw = std::fs::read(path).expect("read server file");
        if path == &server_sqlite_path {
            sqlite_seen = true;
            assert!(!raw.is_empty(), "server.sqlite must be non-empty");
        }
        if path.starts_with(&blobs_dir) {
            blobs_seen += 1;
            assert!(!raw.is_empty(), "blob file must be non-empty");
        }
        for forbidden in SERVER_FORBIDDEN_PLAINTEXTS {
            assert!(
                !contains_subsequence(&raw, forbidden.as_bytes()),
                "ZERO-KNOWLEDGE LEAK DETECTED: found {forbidden:?} in {}",
                path.display()
            );
        }
    }
    assert!(sqlite_seen, "expected server.sqlite");
    assert!(blobs_seen >= 1, "expected at least one encrypted blob");

    // 8. Verify `ng mcp config --client claude|codex|antigravity` & `--out` merge behavior.
    for client in ["claude", "antigravity", "generic"] {
        let cfg_out = run_cli(&alice_ctx, &["ng", "mcp", "config", "--client", client]).await;
        let parsed: Value = serde_json::from_str(&cfg_out)
            .unwrap_or_else(|e| panic!("expected valid JSON for {client}: {e}\n{cfg_out}"));
        assert_eq!(parsed["mcpServers"]["netground"]["args"][4], "--agent");
        assert_eq!(parsed["mcpServers"]["netground"]["args"][5], client);
    }
    let codex_out = run_cli(&alice_ctx, &["ng", "mcp", "config", "--client", "codex"]).await;
    assert!(codex_out.contains("[mcp_servers.netground]"));
    assert!(codex_out.contains("codex"));

    // JSON --out merge preserves existing keys & sibling MCP servers.
    let claude_out_path = exchange_dir.join("claude.json");
    std::fs::write(
        &claude_out_path,
        r#"{"theme":"dark","mcpServers":{"existing":{"command":"npx","args":["demo"]}}}"#,
    )
    .unwrap();
    run_cli(
        &alice_ctx,
        &[
            "ng",
            "mcp",
            "config",
            "--client",
            "claude",
            "--out",
            claude_out_path.to_str().unwrap(),
        ],
    )
    .await;
    let merged_json: Value =
        serde_json::from_str(&std::fs::read_to_string(&claude_out_path).unwrap()).unwrap();
    assert_eq!(merged_json["theme"], "dark");
    assert_eq!(merged_json["mcpServers"]["existing"]["command"], "npx");
    assert!(merged_json["mcpServers"]["netground"]["command"]
        .as_str()
        .is_some());

    // Codex TOML --out appends safely once, then refuses to silently clobber existing section.
    let codex_out_path = exchange_dir.join("config.toml");
    std::fs::write(&codex_out_path, "model = \"gpt-5\"\n").unwrap();
    run_cli(
        &alice_ctx,
        &[
            "ng",
            "mcp",
            "config",
            "--client",
            "codex",
            "--out",
            codex_out_path.to_str().unwrap(),
        ],
    )
    .await;
    let merged_toml = std::fs::read_to_string(&codex_out_path).unwrap();
    assert!(merged_toml.contains("model = \"gpt-5\""));
    assert!(merged_toml.contains("[mcp_servers.netground]"));

    let clobber_err = run_cli_err(
        &alice_ctx,
        &[
            "ng",
            "mcp",
            "config",
            "--client",
            "codex",
            "--out",
            codex_out_path.to_str().unwrap(),
        ],
    )
    .await;
    assert!(clobber_err.contains("netground"));

    server_handle.abort();
}

#[tokio::test]
async fn mcp_audit_output_sanitizes_terminal_control_sequences() {
    let tmp = TempDir::new().unwrap();
    let vault = Arc::new(MemoryVault::new());
    let device = ng_crypto::DeviceIdentity::generate();
    vault.store_device_identity(&device).unwrap();

    let log = EncryptedAuditLog::from_device(tmp.path(), &device);
    log.append(AuditEntry {
        seq: 0,
        timestamp_unix: 1_766_606_954,
        agent_id: "claude\x1b[2J".into(),
        repo_id: None,
        action: "netground_repo_list\r\nFAKE".into(),
        required_tier: "read".into(),
        decision: AuditDecision::Allowed,
        detail: "ok\x1b]0;spoof\x07\tNEXT".into(),
    })
    .unwrap();

    let ctx = CliContext {
        default_data_dir: tmp.path().to_path_buf(),
        vault,
        approval_gate: Arc::new(DenyAllGate),
        passphrase_provider: None,
    };
    let out = run_cli(&ctx, &["ng", "mcp", "audit"]).await;
    assert!(!out.contains('\x1b'));
    assert!(!out.contains('\r'));
    assert!(!out.contains('\t'));
    assert!(!out.contains('\x07'));
    assert!(!out.contains("[2J"));
    assert!(!out.contains("spoof"));
    assert_eq!(out.lines().count(), 1);
    assert!(out.contains("Allowed"));
    assert!(out.contains("FAKE"));
    assert!(out.contains("NEXT"));
}
