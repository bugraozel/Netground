use std::collections::HashMap;
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use async_trait::async_trait;
use ng_core::{AllowAllGate, DenyAllGate, HumanApprovalGate, MemoryVault, NetgroundClient};
use ng_crypto::{
    CodeHistoryPolicy, EncryptedEnvelope, EpochBundle, HybridSigningKeypair, HybridVerifyingKey,
    RepoPolicy, SocialHistoryPolicy,
};
use ng_mcp::{
    bind_http_mcp_server, serve_stdio, AgentTier, EncryptedAuditLog, HttpMcpConfig, McpError,
    McpPolicyStore, McpRouter, MAX_JSONRPC_FRAME_BYTES, MCP_PROTOCOL_VERSION, POLICY_FILE_NAME,
};
use ng_social::SignedSocialEvent;
use ng_sync::{SnapshotRecord, SyncError, SyncTransport};
use ng_vcs::{EncryptedBlobChunk, SignedManifest};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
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
    authed_user: Arc<RwLock<Option<[u8; 32]>>>,
}

impl MockTransport {
    fn new(state: Arc<RwLock<MockServerState>>) -> Self {
        Self {
            state,
            authed_user: Arc::new(RwLock::new(None)),
        }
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
        self.state
            .write()
            .unwrap()
            .identities
            .insert(pubkey_hash, verifying_key.clone());
        Ok(())
    }

    async fn authenticate(
        &self,
        pubkey_hash: [u8; 32],
        _signer: &HybridSigningKeypair,
    ) -> Result<String, SyncError> {
        *self.authed_user.write().unwrap() = Some(pubkey_hash);
        Ok("mock-token".into())
    }

    async fn create_repo(&self, initial_epoch: &EpochBundle) -> Result<(), SyncError> {
        let _ = self.require_auth()?;
        self.state
            .write()
            .unwrap()
            .epochs
            .insert(initial_epoch.repo_id, vec![initial_epoch.clone()]);
        Ok(())
    }

    async fn push_epoch(
        &self,
        expected_epoch: u64,
        next_epoch: &EpochBundle,
    ) -> Result<(), SyncError> {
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
        let _ = self.require_auth()?;
        let mut st = self.state.write().unwrap();
        for blob in blobs {
            st.blobs.insert((repo_id, blob.blob_id), blob.clone());
        }
        Ok(())
    }

    async fn download_blobs(
        &self,
        repo_id: Uuid,
        blob_ids: &[[u8; 32]],
    ) -> Result<Vec<EncryptedBlobChunk>, SyncError> {
        let _ = self.require_auth()?;
        let st = self.state.read().unwrap();
        let mut out = Vec::with_capacity(blob_ids.len());
        for id in blob_ids {
            let chunk = st
                .blobs
                .get(&(repo_id, *id))
                .cloned()
                .ok_or(SyncError::NotFound)?;
            out.push(chunk);
        }
        Ok(out)
    }

    async fn push_manifest_cas(
        &self,
        expected_seq: u64,
        manifest: &SignedManifest,
    ) -> Result<(), SyncError> {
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
        let _ = self.require_auth()?;
        let st = self.state.read().unwrap();
        Ok(st
            .manifests
            .get(&repo_id)
            .and_then(|list| list.last().cloned()))
    }

    async fn push_social_event(
        &self,
        expected_seq: u64,
        event: &SignedSocialEvent,
    ) -> Result<(), SyncError> {
        let _ = self.require_auth()?;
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
        let _ = self.require_auth()?;
        let st = self.state.read().unwrap();
        Ok(st
            .social
            .get(&repo_id)
            .map(|list| list.iter().filter(|e| e.seq > since_seq).cloned().collect())
            .unwrap_or_default())
    }

    async fn create_snapshot(
        &self,
        repo_id: Uuid,
        manifest_seq: u64,
        label_encrypted: &EncryptedEnvelope,
    ) -> Result<SnapshotRecord, SyncError> {
        let _ = self.require_auth()?;
        let rec = SnapshotRecord {
            snapshot_id: Uuid::new_v4(),
            repo_id,
            manifest_seq,
            created_at_unix: 1_766_607_000,
            label_encrypted: label_encrypted.clone(),
        };
        self.state
            .write()
            .unwrap()
            .snapshots
            .entry(repo_id)
            .or_default()
            .push(rec.clone());
        Ok(rec)
    }

    async fn list_snapshots(&self, repo_id: Uuid) -> Result<Vec<SnapshotRecord>, SyncError> {
        let _ = self.require_auth()?;
        let st = self.state.read().unwrap();
        Ok(st.snapshots.get(&repo_id).cloned().unwrap_or_default())
    }
}

struct TestEnv {
    state_dir: TempDir,
    _repo_dir: TempDir,
    repo_id: Uuid,
    router: Arc<McpRouter<MockTransport>>,
}

async fn setup_env(tier: AgentTier, gate: Arc<dyn HumanApprovalGate>) -> TestEnv {
    let state_dir = TempDir::new().unwrap();
    let repo_dir = TempDir::new().unwrap();
    std::fs::write(repo_dir.path().join("README.md"), "# demo\n").unwrap();

    let server_state = Arc::new(RwLock::new(MockServerState::default()));
    let transport = MockTransport::new(Arc::clone(&server_state));
    let vault = Arc::new(MemoryVault::new());

    let client = NetgroundClient::new(
        transport.clone(),
        vault.clone(),
        Arc::new(AllowAllGate),
        state_dir.path(),
    );
    client.init_identity(None).await.unwrap();
    let policy_cfg = RepoPolicy {
        social_history: SocialHistoryPolicy::Full,
        code_history: CodeHistoryPolicy::Full,
        strict_human_presence: false,
    };
    let created = client
        .init_repo(repo_dir.path(), "alpha-repo", policy_cfg)
        .await
        .unwrap();

    let device = ng_core::SecretVault::load_device_identity(vault.as_ref())
        .unwrap()
        .unwrap();
    let policy = Arc::new(McpPolicyStore::new(state_dir.path()));
    policy.grant_repo("claude", created.repo_id, tier).unwrap();
    let audit = Arc::new(EncryptedAuditLog::from_device(state_dir.path(), &device));

    let router = Arc::new(McpRouter::new(
        transport,
        vault,
        state_dir.path(),
        policy,
        audit,
        gate,
    ));

    TestEnv {
        state_dir,
        _repo_dir: repo_dir,
        repo_id: created.repo_id,
        router,
    }
}

struct RawHttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

async fn send_raw_http(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> RawHttpResponse {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() || method == "POST" {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("Connection: close\r\n\r\n");

    stream.write_all(req.as_bytes()).await.unwrap();
    if !body.is_empty() {
        stream.write_all(body).await.unwrap();
    }
    stream.flush().await.unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body_part) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let mut header_map = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            header_map.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }

    RawHttpResponse {
        status,
        headers: header_map,
        body: body_part.to_owned(),
    }
}

#[tokio::test]
async fn stdio_handles_mcp_lifecycle_malformed_and_oversized_frames_cleanly() {
    let env = setup_env(AgentTier::Read, Arc::new(AllowAllGate)).await;
    let unlisted_repo = Uuid::new_v4();

    let mut input = Vec::new();
    input.extend_from_slice(b"   \n");
    input.extend_from_slice(
        br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"test","version":"1.0"}}}"#,
    );
    input.extend_from_slice(b"\r\n");
    input.extend_from_slice(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
    input.extend_from_slice(b"\n");
    input.extend_from_slice(
        br#"{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":99}}"#,
    );
    input.extend_from_slice(b"\n");
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#);
    input.extend_from_slice(b"\n");
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":3,"method":"resources/list"}"#);
    input.extend_from_slice(b"\n");
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":4,"method":"resources/templates/list"}"#);
    input.extend_from_slice(b"\n");
    input.extend_from_slice(
        br#"{"jsonrpc":"2.0","id":5,"method":"resources/read","params":{"uri":"netground://repos"}}"#,
    );
    input.extend_from_slice(b"\n");
    input.extend_from_slice(
        br#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"netground_repo_list","arguments":{}}}"#,
    );
    input.extend_from_slice(b"\n");
    let denied_req = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "netground_repo_status",
            "arguments": { "repo_id": unlisted_repo }
        }
    });
    input.extend_from_slice(denied_req.to_string().as_bytes());
    input.extend_from_slice(b"\n");
    input.extend_from_slice(b"{not valid json\n");
    input.extend_from_slice(br#"{"jsonrpc":"1.0","id":8,"method":"ping"}"#);
    input.extend_from_slice(b"\n");
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":9}"#);
    input.extend_from_slice(b"\n");
    // Oversized frame strictly greater than MAX_JSONRPC_FRAME_BYTES (2 MiB).
    input.resize(input.len() + MAX_JSONRPC_FRAME_BYTES + 1024, b'x');
    input.push(b'\n');
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{}}"#);
    input.extend_from_slice(b"\n");
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":11,"method":"nonexistent/method"}"#);
    input.extend_from_slice(b"\n");
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":12,"method":"ping"}"#);
    input.extend_from_slice(b"\n");

    let mut output = Vec::new();
    serve_stdio(
        Arc::clone(&env.router),
        "claude".to_owned(),
        Cursor::new(input),
        &mut output,
    )
    .await
    .unwrap();

    let out_str = String::from_utf8(output).expect("stdout must contain only valid UTF-8 JSON-RPC");
    assert!(
        out_str.ends_with('\n'),
        "every JSON-RPC response must be newline-terminated"
    );
    let lines: Vec<&str> = out_str.lines().collect();
    assert_eq!(
        lines.len(),
        14,
        "expected exact 14 responses (0 for empty/notifications)"
    );

    let parsed: Vec<Value> = lines
        .iter()
        .map(|l| serde_json::from_str(l).expect("every stdout line must be pure JSON-RPC 2.0"))
        .collect();
    for msg in &parsed {
        assert_eq!(msg["jsonrpc"], "2.0");
    }

    // id 1: initialize
    assert_eq!(parsed[0]["id"], 1);
    assert_eq!(parsed[0]["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
    assert!(parsed[0]["result"]["capabilities"]["tools"].is_object());
    assert!(parsed[0]["result"]["capabilities"]["resources"].is_object());
    assert_eq!(parsed[0]["result"]["serverInfo"]["name"], "netground-mcp");

    // id 2: tools/list
    assert_eq!(parsed[1]["id"], 2);
    let tools = parsed[1]["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 10);
    assert!(tools[0]["inputSchema"].is_object());

    // id 3: resources/list
    assert_eq!(parsed[2]["id"], 3);
    let resources = parsed[2]["result"]["resources"].as_array().unwrap();
    assert_eq!(resources.len(), 3);
    assert_eq!(resources[0]["mimeType"], "application/json");

    // id 4: resources/templates/list
    assert_eq!(parsed[3]["id"], 4);
    let templates = parsed[3]["result"]["resourceTemplates"].as_array().unwrap();
    assert_eq!(templates.len(), 2);
    assert!(templates[0]["uriTemplate"].is_string());

    // id 5: resources/read
    assert_eq!(parsed[4]["id"], 5);
    let contents = parsed[4]["result"]["contents"].as_array().unwrap();
    assert_eq!(contents[0]["uri"], "netground://repos");
    assert_eq!(contents[0]["mimeType"], "application/json");
    let read_val: Value = serde_json::from_str(contents[0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(read_val["repos"][0]["repo_id"], env.repo_id.to_string());

    // id 6: tools/call ok
    assert_eq!(parsed[5]["id"], 6);
    assert_eq!(parsed[5]["result"]["isError"], false);
    assert_eq!(parsed[5]["result"]["content"][0]["type"], "text");
    assert_eq!(
        parsed[5]["result"]["structuredContent"]["repos"][0]["repo_id"],
        env.repo_id.to_string()
    );

    // id 7: unauthorized repo -> -32001
    assert_eq!(parsed[6]["id"], 7);
    assert_eq!(parsed[6]["error"]["code"], -32001);

    // parse error -> -32700
    assert_eq!(parsed[7]["error"]["code"], -32700);

    // id 8: wrong jsonrpc version -> -32600
    assert_eq!(parsed[8]["id"], 8);
    assert_eq!(parsed[8]["error"]["code"], -32600);

    // id 9: missing method -> -32600
    assert_eq!(parsed[9]["id"], 9);
    assert_eq!(parsed[9]["error"]["code"], -32600);

    // oversized frame -> -32600
    assert_eq!(parsed[10]["error"]["code"], -32600);
    assert!(parsed[10]["error"]["message"]
        .as_str()
        .unwrap()
        .contains("2 MiB"));

    // id 10: missing tool name -> -32602
    assert_eq!(parsed[11]["id"], 10);
    assert_eq!(parsed[11]["error"]["code"], -32602);

    // id 11: unknown method -> -32601
    assert_eq!(parsed[12]["id"], 11);
    assert_eq!(parsed[12]["error"]["code"], -32601);

    // id 12: final ping succeeds -> {}
    assert_eq!(parsed[13]["id"], 12);
    assert_eq!(parsed[13]["result"], json!({}));
}

#[tokio::test]
async fn stdio_maps_approval_denied_and_invalid_utf8_cleanly() {
    let env = setup_env(AgentTier::WriteGuarded, Arc::new(DenyAllGate)).await;

    let mut input = Vec::new();
    input.extend_from_slice(&[0xff, 0xfe, b'\n']);
    let ping_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "netground_send_ping",
            "arguments": {
                "repo_id": env.repo_id,
                "message": "blocked ping"
            }
        }
    });
    input.extend_from_slice(ping_req.to_string().as_bytes());
    input.extend_from_slice(b"\n");
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#);
    input.extend_from_slice(b"\n");

    let mut output = Vec::new();
    serve_stdio(
        Arc::clone(&env.router),
        "claude".to_owned(),
        Cursor::new(input),
        &mut output,
    )
    .await
    .unwrap();

    let lines: Vec<Value> = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(lines[0]["error"]["code"], -32700);
    assert_eq!(lines[1]["id"], 1);
    assert_eq!(lines[1]["error"]["code"], -32002);
    assert_eq!(lines[2]["id"], 2);
    assert_eq!(lines[2]["result"], json!({}));
}

#[tokio::test]
async fn stdio_protocol_and_policy_boundary_cases() {
    let env = setup_env(AgentTier::Read, Arc::new(AllowAllGate)).await;
    let unlisted_repo = Uuid::new_v4();

    let mut input = Vec::new();
    // Unlisted repo resources/read -> -32001.
    let read_unlisted = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "resources/read",
        "params": { "uri": format!("netground://repo/{unlisted_repo}/status") }
    });
    input.extend_from_slice(read_unlisted.to_string().as_bytes());
    input.push(b'\n');

    // Caller-spoofed "task failed:" inside repo_id must still map to -32602 (not -32603).
    let spoof_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "netground_repo_status",
            "arguments": { "repo_id": "task failed:" }
        }
    });
    input.extend_from_slice(spoof_req.to_string().as_bytes());
    input.push(b'\n');

    // String request ID succeeds.
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":"str-1","method":"ping"}"#);
    input.push(b'\n');

    // Explicit "id": null is prohibited by MCP 2025-03-26 -> -32600 with id: null.
    input.extend_from_slice(br#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#);
    input.push(b'\n');

    // JSON-RPC batch array is rejected -> -32600.
    input.extend_from_slice(br#"[{"jsonrpc":"2.0","id":3,"method":"ping"}]"#);
    input.push(b'\n');

    // Exact MAX_JSONRPC_FRAME_BYTES (2 MiB) valid frame is accepted.
    let prefix = r#"{"jsonrpc":"2.0","id":42,"method":"ping","params":{"pad":""#;
    let suffix = r#""}}"#;
    let pad_len = MAX_JSONRPC_FRAME_BYTES - prefix.len() - suffix.len();
    let mut exact_frame = String::with_capacity(MAX_JSONRPC_FRAME_BYTES);
    exact_frame.push_str(prefix);
    exact_frame.extend(std::iter::repeat_n('a', pad_len));
    exact_frame.push_str(suffix);
    assert_eq!(exact_frame.len(), MAX_JSONRPC_FRAME_BYTES);
    input.extend_from_slice(exact_frame.as_bytes());
    input.push(b'\n');

    let mut output = Vec::new();
    serve_stdio(
        Arc::clone(&env.router),
        "claude".to_owned(),
        Cursor::new(input),
        &mut output,
    )
    .await
    .unwrap();

    let lines: Vec<Value> = String::from_utf8(output)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 6);

    assert_eq!(lines[0]["id"], 1);
    assert_eq!(lines[0]["error"]["code"], -32001);

    assert_eq!(lines[1]["id"], 2);
    assert_eq!(lines[1]["error"]["code"], -32602);

    assert_eq!(lines[2]["id"], "str-1");
    assert_eq!(lines[2]["result"], json!({}));

    assert!(lines[3]["id"].is_null());
    assert_eq!(lines[3]["error"]["code"], -32600);

    assert!(lines[4]["id"].is_null());
    assert_eq!(lines[4]["error"]["code"], -32600);

    assert_eq!(lines[5]["id"], 42);
    assert_eq!(lines[5]["result"], json!({}));

    // Hand-edited "admin" policy (InvalidPolicy) must map to -32001 on both tools/call and resources/list.
    let admin_policy = json!({
        "version": 1,
        "agents": [
            {
                "agent_id": "claude",
                "grants": [{ "repo_id": env.repo_id, "tier": "admin" }]
            }
        ]
    });
    std::fs::write(
        env.state_dir.path().join(POLICY_FILE_NAME),
        serde_json::to_vec_pretty(&admin_policy).unwrap(),
    )
    .unwrap();

    let mut admin_input = Vec::new();
    admin_input.extend_from_slice(
        br#"{"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"netground_repo_list","arguments":{}}}"#,
    );
    admin_input.push(b'\n');
    admin_input.extend_from_slice(br#"{"jsonrpc":"2.0","id":11,"method":"resources/list"}"#);
    admin_input.push(b'\n');

    let mut admin_output = Vec::new();
    serve_stdio(
        Arc::clone(&env.router),
        "claude".to_owned(),
        Cursor::new(admin_input),
        &mut admin_output,
    )
    .await
    .unwrap();

    let admin_lines: Vec<Value> = String::from_utf8(admin_output)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(admin_lines.len(), 2);
    assert_eq!(admin_lines[0]["id"], 10);
    assert_eq!(admin_lines[0]["error"]["code"], -32001);
    assert_eq!(admin_lines[1]["id"], 11);
    assert_eq!(admin_lines[1]["error"]["code"], -32001);
}

#[tokio::test]
async fn http_mcp_rejects_non_loopback_bind_bad_token_and_cross_origin_rebinding() {
    let env = setup_env(AgentTier::Read, Arc::new(AllowAllGate)).await;

    // 1. Non-loopback bind addresses must be rejected immediately.
    for addr in ["0.0.0.0:0", "[::]:0", "192.168.1.10:0"] {
        let res = bind_http_mcp_server(
            Arc::clone(&env.router),
            HttpMcpConfig {
                bind_addr: addr.parse().unwrap(),
                agent_id: "claude".to_owned(),
            },
        )
        .await;
        assert!(
            matches!(res, Err(McpError::Protocol(_))),
            "expected Protocol error for non-loopback bind {addr}"
        );
    }

    // 2. Bind loopback server on ephemeral port.
    let (listener, running) = bind_http_mcp_server(
        Arc::clone(&env.router),
        HttpMcpConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            agent_id: "claude".to_owned(),
        },
    )
    .await
    .unwrap();
    let addr = running.addr;
    let host = format!("127.0.0.1:{}", addr.port());
    let origin = format!("http://localhost:{}", addr.port());
    let auth_header = format!("Bearer {}", *running.bearer_token);
    assert_eq!(running.bearer_token.len(), 64);

    let server_task = tokio::spawn(async move {
        let _ = axum::serve(listener, running.router).await;
    });

    let init_body = br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;

    // 3. Missing, wrong, empty, or duplicate Bearer token -> 401 with WWW-Authenticate: Bearer.
    let resp = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[("Host", &host), ("Content-Type", "application/json")],
        init_body,
    )
    .await;
    assert_eq!(resp.status, 401);
    assert_eq!(
        resp.headers.get("www-authenticate").map(String::as_str),
        Some("Bearer")
    );

    let resp = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Host", &host),
            ("Authorization", "Bearer deadbeef"),
            ("Content-Type", "application/json"),
        ],
        init_body,
    )
    .await;
    assert_eq!(resp.status, 401);
    assert_eq!(
        resp.headers.get("www-authenticate").map(String::as_str),
        Some("Bearer")
    );

    let resp = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Host", &host),
            ("Authorization", "Bearer "),
            ("Content-Type", "application/json"),
        ],
        init_body,
    )
    .await;
    assert_eq!(resp.status, 401);
    assert_eq!(
        resp.headers.get("www-authenticate").map(String::as_str),
        Some("Bearer")
    );

    let resp = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Host", &host),
            ("Authorization", &auth_header),
            ("Authorization", &auth_header),
            ("Content-Type", "application/json"),
        ],
        init_body,
    )
    .await;
    assert_eq!(resp.status, 401);
    assert_eq!(
        resp.headers.get("www-authenticate").map(String::as_str),
        Some("Bearer")
    );

    // 4. Cross-origin / DNS-rebinding Origin headers and duplicate Origin -> 403.
    for bad_origin in [
        "https://evil.example",
        "http://localhost.evil.com",
        "http://127.0.0.1.evil.com",
        "http://127.0.0.1:3000@evil.com",
        "null",
    ] {
        let resp = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[
                ("Host", &host),
                ("Origin", bad_origin),
                ("Authorization", &auth_header),
                ("Content-Type", "application/json"),
            ],
            init_body,
        )
        .await;
        assert_eq!(
            resp.status, 403,
            "expected 403 for Origin {bad_origin:?}, got {}",
            resp.status
        );
    }

    let dup_origin_resp = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Host", &host),
            ("Origin", &origin),
            ("Origin", &origin),
            ("Authorization", &auth_header),
            ("Content-Type", "application/json"),
        ],
        init_body,
    )
    .await;
    assert_eq!(dup_origin_resp.status, 403);

    // 5. Missing or non-loopback Host headers -> 403; IPv6 loopback Host accepted -> 200.
    let missing_host_resp = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Authorization", &auth_header),
            ("Content-Type", "application/json"),
        ],
        init_body,
    )
    .await;
    assert_eq!(missing_host_resp.status, 403);

    for bad_host in ["evil.example", "localhost.evil.com", "127.0.0.2:8080"] {
        let resp = send_raw_http(
            addr,
            "POST",
            "/mcp",
            &[
                ("Host", bad_host),
                ("Authorization", &auth_header),
                ("Content-Type", "application/json"),
            ],
            init_body,
        )
        .await;
        assert_eq!(
            resp.status, 403,
            "expected 403 for Host {bad_host:?}, got {}",
            resp.status
        );
    }

    let ipv6_host = format!("[::1]:{}", addr.port());
    let ipv6_resp = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Host", &ipv6_host),
            ("Authorization", &auth_header),
            ("Content-Type", "application/json"),
        ],
        init_body,
    )
    .await;
    assert_eq!(ipv6_resp.status, 200);

    // 6. Valid loopback Bearer POST /mcp initialize, tools/list, tools/call, and notification.
    let resp = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Host", &host),
            ("Origin", &origin),
            ("Authorization", &auth_header),
            ("Content-Type", "application/json"),
        ],
        init_body,
    )
    .await;
    assert_eq!(resp.status, 200);
    assert!(resp
        .headers
        .get("content-type")
        .is_some_and(|ct| ct.contains("application/json")));
    let init_json: Value = serde_json::from_str(&resp.body).unwrap();
    assert_eq!(init_json["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);

    let list_resp = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Host", &host),
            ("Authorization", &auth_header),
            ("Content-Type", "application/json"),
        ],
        br#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
    )
    .await;
    assert_eq!(list_resp.status, 200);
    let list_json: Value = serde_json::from_str(&list_resp.body).unwrap();
    assert_eq!(list_json["result"]["tools"].as_array().unwrap().len(), 10);

    let call_resp = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Host", &host),
            ("Authorization", &auth_header),
            ("Content-Type", "application/json"),
        ],
        br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"netground_repo_list","arguments":{}}}"#,
    )
    .await;
    assert_eq!(call_resp.status, 200);
    let call_json: Value = serde_json::from_str(&call_resp.body).unwrap();
    assert_eq!(
        call_json["result"]["structuredContent"]["repos"][0]["repo_id"],
        env.repo_id.to_string()
    );

    let notify_resp = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Host", &host),
            ("Authorization", &auth_header),
            ("Content-Type", "application/json"),
        ],
        br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
    )
    .await;
    assert_eq!(notify_resp.status, 202);
    assert!(notify_resp.body.is_empty());

    // 7. Oversized POST /mcp body rejected by DefaultBodyLimit.
    let huge = vec![b'a'; MAX_JSONRPC_FRAME_BYTES + 1];
    let huge_resp = send_raw_http(
        addr,
        "POST",
        "/mcp",
        &[
            ("Host", &host),
            ("Authorization", &auth_header),
            ("Content-Type", "application/json"),
        ],
        &huge,
    )
    .await;
    assert_eq!(huge_resp.status, 413);

    // 8. GET /mcp/sse enforces auth + anti-DNS-rebinding and streams text/event-stream.
    let sse_unauth = send_raw_http(addr, "GET", "/mcp/sse", &[("Host", &host)], &[]).await;
    assert_eq!(sse_unauth.status, 401);

    let sse_bad_origin = send_raw_http(
        addr,
        "GET",
        "/mcp/sse",
        &[
            ("Host", &host),
            ("Origin", "https://evil.example"),
            ("Authorization", &auth_header),
        ],
        &[],
    )
    .await;
    assert_eq!(sse_bad_origin.status, 403);

    let mut sse_stream = TcpStream::connect(addr).await.unwrap();
    let sse_req = format!(
        "GET /mcp/sse HTTP/1.1\r\nHost: {host}\r\nAuthorization: {auth_header}\r\nAccept: text/event-stream\r\n\r\n"
    );
    sse_stream.write_all(sse_req.as_bytes()).await.unwrap();
    sse_stream.flush().await.unwrap();

    let mut reader = BufReader::new(sse_stream);
    let mut sse_head = String::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            assert!(n > 0, "SSE closed unexpectedly");
            sse_head.push_str(&line);
            if sse_head.ends_with("\r\n\r\n") {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert!(sse_head.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(sse_head
        .to_ascii_lowercase()
        .contains("content-type: text/event-stream"));

    let mut sse_event = String::new();
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).await.unwrap();
            assert!(n > 0, "SSE ended before ready event");
            sse_event.push_str(&line);
            if sse_event.contains("\n\n") || sse_event.contains("\r\n\r\n") {
                break;
            }
        }
    })
    .await
    .unwrap();
    assert!(
        sse_event.contains("event: ready"),
        "expected initial ready SSE event, got {sse_event:?}"
    );

    server_task.abort();
}
