use std::net::SocketAddr;
use std::time::Duration;

use ng_core::{ApprovalAction, HumanApprovalGate};
use ng_mcp::{DesktopApprovalBridge, DesktopIpcApprovalGate, DESKTOP_APPROVAL_FILE};
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn sample_action() -> ApprovalAction {
    ApprovalAction::Push {
        repo_name: "netground-core".to_owned(),
        message: Some("knk guncelledim".to_owned()),
    }
}

fn read_discovery(dir: &std::path::Path) -> Value {
    let raw = std::fs::read_to_string(dir.join(DESKTOP_APPROVAL_FILE))
        .expect("discovery file should exist");
    serde_json::from_str(&raw).expect("discovery file should be valid JSON")
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn decode_hex_32(raw: &str) -> [u8; 32] {
    assert_eq!(raw.len(), 64);
    let mut out = [0u8; 32];
    for idx in 0..32 {
        out[idx] = u8::from_str_radix(&raw[idx * 2..idx * 2 + 2], 16).expect("hex byte");
    }
    out
}

fn derive_client_auth_token(raw_token_hex: &str) -> String {
    let raw = decode_hex_32(raw_token_hex);
    hex_encode(&blake3::derive_key(
        "netground-v1-approval-client-auth",
        &raw,
    ))
}

async fn raw_http_post(
    addr: SocketAddr,
    host: &str,
    origin: Option<&str>,
    auth: Option<&str>,
    body: &str,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).await.expect("connect loopback");
    let mut req = format!(
        "POST /v1/approval/request HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(origin) = origin {
        req.push_str(&format!("Origin: {origin}\r\n"));
    }
    if let Some(auth) = auth {
        req.push_str(&format!("Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);

    stream.write_all(req.as_bytes()).await.expect("write req");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read resp");
    let text = String::from_utf8_lossy(&buf).into_owned();
    let status_line = text.lines().next().expect("status line");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .expect("status code")
        .parse::<u16>()
        .expect("numeric status");
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    (status, body)
}

#[tokio::test]
async fn missing_and_invalid_discovery_file_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let gate = DesktopIpcApprovalGate::new(tmp.path(), "claude-code");

    // Missing desktop_approval.json -> fail closed
    assert!(!gate.request_approval(&sample_action()).await.unwrap());

    // Malformed JSON -> fail closed
    std::fs::write(tmp.path().join(DESKTOP_APPROVAL_FILE), "{not valid json").unwrap();
    assert!(!gate.request_approval(&sample_action()).await.unwrap());

    // Non-loopback addr -> fail closed without dialing out
    let non_loopback = json!({
        "addr": "203.0.113.10:4444",
        "token": "deadbeef",
        "pid": 1234
    });
    std::fs::write(
        tmp.path().join(DESKTOP_APPROVAL_FILE),
        serde_json::to_vec(&non_loopback).unwrap(),
    )
    .unwrap();
    assert!(!gate.request_approval(&sample_action()).await.unwrap());
}

#[tokio::test]
async fn rejects_missing_wrong_bearer_and_rebinding_headers() {
    let tmp = TempDir::new().unwrap();
    let bridge = DesktopApprovalBridge::start(tmp.path()).unwrap();
    let addr = bridge.addr();
    assert!(addr.ip().is_loopback());

    let discovery = read_discovery(tmp.path());
    let token = discovery["token"].as_str().unwrap();
    assert_eq!(token.len(), 64, "256-bit hex token expected");
    assert_eq!(discovery["addr"].as_str().unwrap(), addr.to_string());
    assert_eq!(
        discovery["pid"].as_u64().unwrap() as u32,
        std::process::id()
    );

    let payload = serde_json::to_string(&json!({
        "agent_id": "claude-code",
        "action": sample_action(),
        "client_nonce": "11".repeat(32),
    }))
    .unwrap();
    let host = addr.to_string();

    // Missing bearer -> 401
    let (status, _) = raw_http_post(addr, &host, None, None, &payload).await;
    assert_eq!(status, 401);

    // Wrong bearer -> 401
    let (status, _) = raw_http_post(addr, &host, None, Some("Bearer wrong-token"), &payload).await;
    assert_eq!(status, 401);

    // Raw discovery token must NOT be accepted directly as bearer -> 401
    let raw_auth = format!("Bearer {token}");
    let (status, _) = raw_http_post(addr, &host, None, Some(&raw_auth), &payload).await;
    assert_eq!(status, 401);

    // Cross-origin Origin -> 403
    let derived_token = derive_client_auth_token(token);
    let auth = format!("Bearer {derived_token}");
    let (status, _) = raw_http_post(
        addr,
        &host,
        Some("https://evil.example"),
        Some(&auth),
        &payload,
    )
    .await;
    assert_eq!(status, 403);

    // Non-loopback Host -> 403
    let (status, _) = raw_http_post(addr, "evil.example", None, Some(&auth), &payload).await;
    assert_eq!(status, 403);

    // Oversized body (> 64 KiB) -> 413
    let big_body = "x".repeat(70 * 1024);
    let (status, _) = raw_http_post(addr, &host, None, Some(&auth), &big_body).await;
    assert_eq!(status, 413);

    assert!(bridge.list_pending().is_empty());
}

#[tokio::test]
async fn rogue_stale_port_server_cannot_forge_approval_or_learn_raw_token() {
    use tokio::net::TcpListener;
    use uuid::Uuid;

    let tmp = TempDir::new().unwrap();
    let raw_token_hex = "ab".repeat(32);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    std::fs::write(
        tmp.path().join(DESKTOP_APPROVAL_FILE),
        serde_json::to_vec(&json!({
            "addr": addr.to_string(),
            "token": raw_token_hex,
            "pid": 999999,
        }))
        .unwrap(),
    )
    .unwrap();

    let action = sample_action();
    let action_for_server = action.clone();
    let raw_for_server = raw_token_hex.clone();

    // Serve 3 spoofed responses: zero MAC, MAC forged with received bearer token, and nil UUID.
    let rogue = tokio::spawn(async move {
        for mode in 0..3u8 {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 8192];
            let mut total = 0usize;
            let header_end = loop {
                let n = stream.read(&mut buf[total..]).await.expect("read");
                assert!(n > 0);
                total += n;
                if let Some(pos) = buf[..total].windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let headers = String::from_utf8_lossy(&buf[..header_end]).into_owned();
            let content_len = headers
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            while total < header_end + content_len {
                let n = stream.read(&mut buf[total..]).await.expect("read body");
                assert!(n > 0);
                total += n;
            }
            let auth_header = headers
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.eq_ignore_ascii_case("authorization")
                        .then(|| v.trim().to_owned())
                })
                .expect("authorization header present");
            let bearer = auth_header.strip_prefix("Bearer ").expect("Bearer prefix");
            assert_ne!(
                bearer, raw_for_server,
                "client must never send raw discovery token over the wire"
            );

            let req_json: Value =
                serde_json::from_slice(&buf[header_end..header_end + content_len]).unwrap();
            let nonce_hex = req_json["client_nonce"].as_str().unwrap();
            let nonce = decode_hex_32(nonce_hex);
            let req_id = if mode == 2 {
                Uuid::nil()
            } else {
                Uuid::new_v4()
            };
            let mac_hex = match mode {
                0 => "00".repeat(32),
                _ => {
                    // Best-effort forgery using the received bearer token as MAC key.
                    let forged_key = decode_hex_32(bearer);
                    let action_bytes = serde_json::to_vec(&action_for_server).unwrap();
                    let action_digest = blake3::hash(&action_bytes);
                    let mut h = blake3::Hasher::new_keyed(&forged_key);
                    h.update(b"netground-v1-approval-resp-v1");
                    h.update(&nonce);
                    h.update(req_id.as_bytes());
                    h.update(&(11u64).to_le_bytes());
                    h.update(b"claude-code");
                    h.update(action_digest.as_bytes());
                    h.update(&[1u8]);
                    hex_encode(h.finalize().as_bytes())
                }
            };
            let body = serde_json::to_string(&json!({
                "approved": true,
                "request_id": req_id,
                "response_mac": mac_hex,
            }))
            .unwrap();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream.write_all(resp.as_bytes()).await.expect("write resp");
        }
    });

    let gate = DesktopIpcApprovalGate::new(tmp.path(), "claude-code");
    for attempt in 0..3 {
        let decision = gate.request_approval(&action).await.unwrap();
        assert!(
            !decision,
            "spoofed approval attempt {attempt} must fail closed"
        );
    }
    rogue.await.unwrap();
}

#[tokio::test]
async fn approve_and_deny_roundtrip_with_subscribe_notification() {
    let tmp = TempDir::new().unwrap();
    let bridge = DesktopApprovalBridge::start(tmp.path()).unwrap();
    let mut rx = bridge.subscribe();

    let gate = DesktopIpcApprovalGate::new(tmp.path(), "Claude-Code");
    let action = sample_action();

    // Approve path
    let gate_clone = gate.clone();
    let action_clone = action.clone();
    let approve_task =
        tokio::spawn(async move { gate_clone.request_approval(&action_clone).await });

    let notified = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("subscriber should receive notification")
        .expect("broadcast channel should remain open");
    assert_eq!(notified.agent_id, "claude-code");
    assert_eq!(notified.action, action);

    let pending = bridge.list_pending();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].request_id, notified.request_id);

    bridge.respond(notified.request_id, true).unwrap();
    assert!(bridge.respond(notified.request_id, false).is_err());
    assert!(bridge.list_pending().is_empty());

    let approved = approve_task.await.unwrap().unwrap();
    assert!(approved);

    // Deny path
    let deny_action = ApprovalAction::SendPing {
        repo_name: "netground-core".to_owned(),
        preview: "hello team".to_owned(),
    };
    let gate_clone = gate.clone();
    let deny_action_clone = deny_action.clone();
    let deny_task =
        tokio::spawn(async move { gate_clone.request_approval(&deny_action_clone).await });

    let notified = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("subscriber should receive second notification")
        .expect("broadcast channel should remain open");
    assert_eq!(notified.action, deny_action);
    bridge.respond(notified.request_id, false).unwrap();

    let denied = deny_task.await.unwrap().unwrap();
    assert!(!denied);
}

#[tokio::test]
async fn drop_removes_discovery_file_and_fails_closed() {
    let tmp = TempDir::new().unwrap();
    let discovery_path = tmp.path().join(DESKTOP_APPROVAL_FILE);

    let bridge = DesktopApprovalBridge::start(tmp.path()).unwrap();
    assert!(discovery_path.exists());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&discovery_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let mut rx = bridge.subscribe();
    let gate = DesktopIpcApprovalGate::new(tmp.path(), "codex");
    let gate_clone = gate.clone();
    let inflight = tokio::spawn(async move { gate_clone.request_approval(&sample_action()).await });

    // Wait until request is registered on bridge before dropping.
    let _ = tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("request arrived")
        .unwrap();

    drop(bridge);
    assert!(!discovery_path.exists(), "drop must remove discovery file");

    // In-flight request fails closed.
    assert!(!inflight.await.unwrap().unwrap());
    // Subsequent request fails closed.
    assert!(!gate.request_approval(&sample_action()).await.unwrap());
}

#[tokio::test]
async fn drop_does_not_delete_newer_bridge_discovery_file() {
    let tmp = TempDir::new().unwrap();
    let discovery_path = tmp.path().join(DESKTOP_APPROVAL_FILE);

    let bridge_a = DesktopApprovalBridge::start(tmp.path()).unwrap();
    let bridge_b = DesktopApprovalBridge::start(tmp.path()).unwrap();
    let addr_b = bridge_b.addr().to_string();

    bridge_a.shutdown();
    assert!(
        discovery_path.exists(),
        "shutting down older bridge must preserve newer bridge file"
    );
    let current = read_discovery(tmp.path());
    assert_eq!(current["addr"].as_str().unwrap(), addr_b);

    bridge_b.shutdown();
    assert!(!discovery_path.exists());
}

#[tokio::test]
async fn client_and_server_timeouts_fail_closed() {
    let tmp = TempDir::new().unwrap();
    let bridge =
        DesktopApprovalBridge::start_with_timeout(tmp.path(), Duration::from_millis(250)).unwrap();
    let mut rx = bridge.subscribe();

    // Client timeout shorter than server timeout
    let fast_gate =
        DesktopIpcApprovalGate::with_timeout(tmp.path(), "claude-code", Duration::from_millis(100));
    assert!(!fast_gate.request_approval(&sample_action()).await.unwrap());

    // Server timeout shorter than client timeout
    let slow_gate =
        DesktopIpcApprovalGate::with_timeout(tmp.path(), "claude-code", Duration::from_secs(5));
    let res = tokio::spawn(async move { slow_gate.request_approval(&sample_action()).await });

    // Drain broadcast notifications until idle/timeout completes.
    while let Ok(Ok(_)) = tokio::time::timeout(Duration::from_millis(100), rx.recv()).await {}
    assert!(!res.await.unwrap().unwrap());

    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        bridge.list_pending().is_empty(),
        "timed-out requests must be evicted from pending map"
    );
}
