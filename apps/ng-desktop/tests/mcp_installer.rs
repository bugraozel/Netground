use std::{fs, path::Path, time::Duration};

use ng_core::{ApprovalAction, HumanApprovalGate};
use ng_desktop::mcp_installer::{disconnect_mcp_config, install_mcp_config, probe_approval_bridge};
use ng_mcp::{DesktopApprovalBridge, DesktopIpcApprovalGate, McpClientKind};
use serde_json::{json, Value};

#[test]
fn installs_json_and_toml_with_exact_backups_and_no_duplicate_entry() {
    let root = tempfile::tempdir().unwrap();
    let command = root.path().join("bin").join("ng");
    let data_dir = root.path().join("state");
    let json = r#"{"theme":"dark","mcpServers":{"other":{"command":"other-mcp"}}}"#;
    let toml =
        "# keep this comment\nmodel = 'my-model'\n\n[mcp_servers.other]\ncommand = 'other-mcp'\n";
    for (client, original) in [
        (McpClientKind::Claude, json),
        (McpClientKind::Antigravity, json),
        (McpClientKind::Codex, toml),
    ] {
        let config = root.path().join(client.agent_id());
        fs::write(&config, original).unwrap();
        let backup = install_mcp_config(client, &config, &command, &data_dir)
            .unwrap()
            .unwrap();
        assert_eq!(backup.extension(), Some(std::ffi::OsStr::new("bak")));
        assert_eq!(fs::read_to_string(backup).unwrap(), original);
        let merged = fs::read_to_string(&config).unwrap();
        assert!(merged.contains("other-mcp"));
        assert!(merged.contains("--data-dir"));
        if client == McpClientKind::Codex {
            assert!(merged.contains("# keep this comment"));
            assert!(merged.contains("my-model"));
            let parsed = merged.parse::<toml_edit::DocumentMut>().unwrap();
            assert_eq!(
                parsed["mcp_servers"]["netground"]["command"].as_str(),
                command.to_str()
            );
        } else {
            let parsed = serde_json::from_str::<Value>(&merged).unwrap();
            assert_eq!(parsed["theme"], "dark");
            assert_eq!(parsed["mcpServers"]["netground"]["command"], json!(command));
        }
        assert!(install_mcp_config(client, &config, &command, &data_dir)
            .unwrap()
            .is_none());
        assert_eq!(fs::read_to_string(&config).unwrap(), merged);
    }
}

#[test]
fn disconnect_preserves_unrelated_edits_and_refuses_changed_entry() {
    let root = tempfile::tempdir().unwrap();
    let command = root.path().join("ng");
    for client in [McpClientKind::Claude, McpClientKind::Codex] {
        let path = root.path().join(client.agent_id());
        install_mcp_config(client, &path, &command, root.path()).unwrap();
        let installed = fs::read_to_string(&path).unwrap();
        let unrelated = if client == McpClientKind::Codex {
            format!("model = 'keep'\n{installed}")
        } else {
            installed.replacen('{', "{\"theme\":\"keep\",", 1)
        };
        let changed = unrelated.replace("--data-dir", "--other-dir");
        fs::write(&path, &changed).unwrap();
        assert!(disconnect_mcp_config(client, &path, &command, root.path()).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), changed);
        fs::write(&path, &unrelated).unwrap();
        let backup = disconnect_mcp_config(client, &path, &command, root.path()).unwrap();
        assert_eq!(fs::read_to_string(backup).unwrap(), unrelated);
        let remaining = fs::read_to_string(path).unwrap();
        assert!(remaining.contains("keep"));
        assert!(!remaining.contains("netground"));
    }
}

#[test]
fn rejects_malformed_configs_without_replacing_or_backing_them_up() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("config.toml");
    fs::write(&path, "[malformed").unwrap();
    assert!(install_mcp_config(McpClientKind::Codex, &path, Path::new("ng"), root.path()).is_err());
    assert_eq!(fs::read_to_string(path).unwrap(), "[malformed");
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
}

#[tokio::test]
async fn approval_probe_checks_running_bridge_without_queuing_approvals() {
    let root = tempfile::tempdir().unwrap();
    assert!(!probe_approval_bridge(root.path()).await);
    let bridge = DesktopApprovalBridge::start(root.path()).unwrap();
    assert!(probe_approval_bridge(root.path()).await);
    assert!(bridge.list_pending().is_empty());
    bridge.teardown();
    assert!(!probe_approval_bridge(root.path()).await);
}

#[tokio::test]
async fn expired_approval_cannot_be_granted_later() {
    let root = tempfile::tempdir().unwrap();
    let bridge =
        DesktopApprovalBridge::start_with_timeout(root.path(), Duration::from_secs(1)).unwrap();
    let mut events = bridge.subscribe();
    let gate = DesktopIpcApprovalGate::with_timeout(root.path(), "codex", Duration::from_secs(5));
    let task = tokio::spawn(async move {
        gate.request_approval(&ApprovalAction::SaveLocal {
            repo_name: "fixture".into(),
        })
        .await
    });
    let request = tokio::time::timeout(Duration::from_secs(5), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(!task.await.unwrap().unwrap());
    assert!(bridge.list_pending().is_empty());
    assert!(bridge.respond(request.request_id, true).is_err());
}
