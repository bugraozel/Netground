//! Auto-config snippet generators and safe JSON config mergers for MCP clients.

use std::fmt;
use std::fmt::Write as _;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::policy::normalize_agent_id;
use crate::McpError;

/// Default MCP server entry name used in generated client configurations.
pub const DEFAULT_MCP_SERVER_NAME: &str = "netground";

const MAX_SERVER_NAME_LEN: usize = 64;

/// Supported MCP client targets for `ng mcp config`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum McpClientKind {
    Claude,
    Codex,
    Antigravity,
    Generic,
}

impl McpClientKind {
    /// Canonical agent ID passed to `ng mcp serve --agent <id>`.
    pub const fn agent_id(&self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::Generic => "generic",
        }
    }

    const fn format(&self) -> &'static str {
        match self {
            Self::Codex => "toml",
            Self::Claude | Self::Antigravity | Self::Generic => "json",
        }
    }

    const fn suggested_path_hint(&self) -> &'static str {
        match self {
            Self::Claude => "~/.claude.json",
            Self::Codex => "~/.codex/config.toml",
            Self::Antigravity => "~/.gemini/antigravity/mcp_config.json",
            Self::Generic => "mcp_config.json",
        }
    }
}

impl fmt::Display for McpClientKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.agent_id())
    }
}

/// Generated MCP client configuration snippet and destination hint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct GeneratedClientConfig {
    pub client: McpClientKind,
    pub format: &'static str,
    pub suggested_path_hint: String,
    pub snippet: String,
}

/// Generate a standalone MCP configuration snippet for `client` without embedding any secrets.
pub fn generate_client_config(
    client: McpClientKind,
    ng_binary_path: &Path,
    data_dir: Option<&Path>,
) -> GeneratedClientConfig {
    let snippet = match client {
        McpClientKind::Codex => render_codex_toml(ng_binary_path, client.agent_id(), data_dir),
        McpClientKind::Claude | McpClientKind::Antigravity | McpClientKind::Generic => {
            merge_json_mcp_config(
                None,
                DEFAULT_MCP_SERVER_NAME,
                ng_binary_path,
                client.agent_id(),
                data_dir,
            )
            .unwrap_or_default()
        }
    };

    GeneratedClientConfig {
        client,
        format: client.format(),
        suggested_path_hint: client.suggested_path_hint().to_string(),
        snippet,
    }
}

/// Safely insert or update `mcpServers[server_name]` in a JSON MCP config while preserving all
/// existing top-level keys and other `mcpServers` entries.
pub fn merge_json_mcp_config(
    existing_json: Option<&str>,
    server_name: &str,
    ng_binary_path: &Path,
    agent_id: &str,
    data_dir: Option<&Path>,
) -> Result<String, McpError> {
    let server_name = validate_server_name(server_name)?;
    let normalized_agent = normalize_agent_id(agent_id)?;

    let mut root = match existing_json {
        None => Map::new(),
        Some(raw) if raw.trim().is_empty() => Map::new(),
        Some(raw) => {
            let parsed: Value = serde_json::from_str(raw)
                .map_err(|e| McpError::Protocol(format!("invalid MCP JSON config: {e}")))?;
            match parsed {
                Value::Object(map) => map,
                _ => {
                    return Err(McpError::Protocol(
                        "MCP JSON config root must be a JSON object".into(),
                    ));
                }
            }
        }
    };

    let servers_value = root
        .entry("mcpServers".to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    let servers = servers_value.as_object_mut().ok_or_else(|| {
        McpError::Protocol("MCP JSON config field 'mcpServers' must be a JSON object".into())
    })?;

    servers.insert(
        server_name.to_string(),
        build_json_server_entry(ng_binary_path, &normalized_agent, data_dir),
    );

    serde_json::to_string_pretty(&Value::Object(root))
        .map_err(|e| McpError::Protocol(format!("failed to serialize MCP JSON config: {e}")))
}

fn validate_server_name(raw: &str) -> Result<&str, McpError> {
    if raw.is_empty() {
        return Err(McpError::Protocol("server_name must not be empty".into()));
    }
    if raw.len() > MAX_SERVER_NAME_LEN {
        return Err(McpError::Protocol(format!(
            "server_name exceeds maximum length of {MAX_SERVER_NAME_LEN} characters"
        )));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(McpError::Protocol(format!(
            "server_name {raw:?} contains disallowed characters (allowed: ASCII letters, digits, '-', '_', '.')"
        )));
    }
    Ok(raw)
}

fn build_serve_args(agent_id: &str, data_dir: Option<&Path>) -> Vec<String> {
    let mut args = vec![
        "mcp".to_string(),
        "serve".to_string(),
        "--transport".to_string(),
        "stdio".to_string(),
        "--agent".to_string(),
        agent_id.to_string(),
    ];
    if let Some(dir) = data_dir {
        args.push("--data-dir".to_string());
        args.push(dir.to_string_lossy().into_owned());
    }
    args
}

fn build_json_server_entry(
    ng_binary_path: &Path,
    agent_id: &str,
    data_dir: Option<&Path>,
) -> Value {
    json!({
        "command": ng_binary_path.to_string_lossy(),
        "args": build_serve_args(agent_id, data_dir),
    })
}

fn render_codex_toml(ng_binary_path: &Path, agent_id: &str, data_dir: Option<&Path>) -> String {
    let command = toml_basic_string(&ng_binary_path.to_string_lossy());
    let args: Vec<String> = build_serve_args(agent_id, data_dir)
        .into_iter()
        .map(|arg| toml_basic_string(&arg))
        .collect();
    format!(
        "[mcp_servers.{DEFAULT_MCP_SERVER_NAME}]\ncommand = {command}\nargs = [{}]\n",
        args.join(", ")
    )
}

fn toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\u{0008}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{000C}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    const FORBIDDEN_SECRET_TERMS: &[&str] = &[
        "secret",
        "private_key",
        "passphrase",
        "mnemonic",
        "token",
        "password",
        "api_key",
    ];

    fn assert_no_secrets(text: &str) {
        let lower = text.to_ascii_lowercase();
        for term in FORBIDDEN_SECRET_TERMS {
            assert!(
                !lower.contains(term),
                "generated config unexpectedly contained forbidden term {term:?}:\n{text}"
            );
        }
    }

    fn unescape_toml_basic_string(raw: &str) -> String {
        let inner = raw
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .expect("TOML basic string must be wrapped in double quotes");
        let mut out = String::new();
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch != '\\' {
                assert!(
                    !ch.is_control(),
                    "unescaped control character {:?} in TOML basic string",
                    ch
                );
                out.push(ch);
                continue;
            }
            match chars.next().expect("dangling backslash in TOML string") {
                '\\' => out.push('\\'),
                '"' => out.push('"'),
                'b' => out.push('\u{0008}'),
                't' => out.push('\t'),
                'n' => out.push('\n'),
                'f' => out.push('\u{000C}'),
                'r' => out.push('\r'),
                'u' => {
                    let hex: String = (&mut chars).take(4).collect();
                    assert_eq!(hex.len(), 4, "short \\u escape in TOML");
                    let code = u32::from_str_radix(&hex, 16).expect("valid hex in \\u");
                    out.push(char::from_u32(code).expect("valid unicode scalar"));
                }
                other => panic!("unexpected TOML escape \\{other}"),
            }
        }
        out
    }

    #[test]
    fn generates_valid_json_configs_for_claude_antigravity_and_generic() {
        let bin = Path::new(r"C:\Program Files\Netground\ng.exe");
        let cases = [
            (McpClientKind::Claude, "claude", "~/.claude.json"),
            (
                McpClientKind::Antigravity,
                "antigravity",
                "~/.gemini/antigravity/mcp_config.json",
            ),
            (McpClientKind::Generic, "generic", "mcp_config.json"),
        ];

        for (kind, expected_agent, expected_hint) in cases {
            assert_eq!(kind.agent_id(), expected_agent);
            assert_eq!(kind.to_string(), expected_agent);

            let cfg = generate_client_config(kind, bin, None);
            assert_eq!(cfg.client, kind);
            assert_eq!(cfg.format, "json");
            assert_eq!(cfg.suggested_path_hint, expected_hint);
            assert_no_secrets(&cfg.snippet);

            let parsed: Value =
                serde_json::from_str(&cfg.snippet).expect("snippet should be valid JSON");
            let server = &parsed["mcpServers"]["netground"];
            assert_eq!(server["command"], r"C:\Program Files\Netground\ng.exe");
            assert_eq!(
                server["args"],
                serde_json::json!([
                    "mcp",
                    "serve",
                    "--transport",
                    "stdio",
                    "--agent",
                    expected_agent
                ])
            );
        }
    }

    #[test]
    fn includes_data_dir_when_provided_for_json_and_codex() {
        let bin = Path::new("/usr/local/bin/ng");
        let data_dir = Path::new(r"C:\Users\Alice\.netground");

        let claude = generate_client_config(McpClientKind::Claude, bin, Some(data_dir));
        let parsed: Value = serde_json::from_str(&claude.snippet).unwrap();
        assert_eq!(
            parsed["mcpServers"]["netground"]["args"],
            serde_json::json!([
                "mcp",
                "serve",
                "--transport",
                "stdio",
                "--agent",
                "claude",
                "--data-dir",
                r"C:\Users\Alice\.netground"
            ])
        );
        assert_no_secrets(&claude.snippet);

        let codex = generate_client_config(McpClientKind::Codex, bin, Some(data_dir));
        assert_eq!(codex.format, "toml");
        assert!(codex.snippet.contains(r#"--data-dir"#));
        assert!(codex.snippet.contains(r#""C:\\Users\\Alice\\.netground""#));
        assert_no_secrets(&codex.snippet);
    }

    #[test]
    fn generates_valid_toml_for_codex_with_windows_path_and_control_escaping() {
        let bin = Path::new("C:\\Users\\Dev\"One\\bin\\ng\t\n\x07.exe");
        let cfg = generate_client_config(McpClientKind::Codex, bin, None);

        assert_eq!(cfg.client, McpClientKind::Codex);
        assert_eq!(cfg.format, "toml");
        assert_eq!(cfg.suggested_path_hint, "~/.codex/config.toml");
        assert_no_secrets(&cfg.snippet);

        let lines: Vec<&str> = cfg.snippet.lines().collect();
        assert_eq!(lines[0], "[mcp_servers.netground]");

        let cmd_line = lines[1]
            .strip_prefix("command = ")
            .expect("second line must be command");
        assert_eq!(
            unescape_toml_basic_string(cmd_line),
            "C:\\Users\\Dev\"One\\bin\\ng\t\n\x07.exe"
        );
        assert!(cmd_line.contains(r#"\\"#));
        assert!(cmd_line.contains(r#"\""#));
        assert!(cmd_line.contains(r#"\t"#));
        assert!(cmd_line.contains(r#"\n"#));
        assert!(cmd_line.contains(r#"\u0007"#));

        let args_line = lines[2]
            .strip_prefix("args = ")
            .expect("third line must be args");
        let inner = args_line
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .expect("args must be a TOML array");
        let decoded_args: Vec<String> = inner.split(", ").map(unescape_toml_basic_string).collect();
        assert_eq!(
            decoded_args,
            vec!["mcp", "serve", "--transport", "stdio", "--agent", "codex"]
        );
    }

    #[test]
    fn merge_json_mcp_config_preserves_existing_keys_and_other_servers() {
        let existing = r#"{
  "theme": "dark",
  "telemetry": false,
  "mcpServers": {
    "other-server": {
      "command": "npx",
      "args": ["-y", "other-mcp"]
    },
    "netground": {
      "command": "/old/ng",
      "args": ["stale"]
    }
  }
}"#;
        let bin = Path::new(r"C:\Tools\ng.exe");
        let merged = merge_json_mcp_config(
            Some(existing),
            "netground",
            bin,
            "Claude",
            Some(Path::new(r"D:\ng-data")),
        )
        .expect("merge should succeed");
        assert_no_secrets(&merged);

        let parsed: Value = serde_json::from_str(&merged).unwrap();
        assert_eq!(parsed["theme"], "dark");
        assert_eq!(parsed["telemetry"], false);
        assert_eq!(
            parsed["mcpServers"]["other-server"],
            serde_json::json!({
                "command": "npx",
                "args": ["-y", "other-mcp"]
            })
        );
        assert_eq!(
            parsed["mcpServers"]["netground"]["command"],
            r"C:\Tools\ng.exe"
        );
        assert_eq!(
            parsed["mcpServers"]["netground"]["args"],
            serde_json::json!([
                "mcp",
                "serve",
                "--transport",
                "stdio",
                "--agent",
                "claude",
                "--data-dir",
                r"D:\ng-data"
            ])
        );
    }

    #[test]
    fn merge_json_mcp_config_handles_empty_and_rejects_malformed_inputs() {
        let bin = Path::new("/usr/bin/ng");

        let from_none = merge_json_mcp_config(None, "netground", bin, "generic", None).unwrap();
        let from_blank =
            merge_json_mcp_config(Some("   \n\t "), "netground", bin, "generic", None).unwrap();
        assert_eq!(from_none, from_blank);

        let parsed: Value = serde_json::from_str(&from_none).unwrap();
        assert_eq!(parsed["mcpServers"]["netground"]["command"], "/usr/bin/ng");

        // Preserves top-level keys when mcpServers was missing
        let no_servers = r#"{"user": "alice"}"#;
        let added =
            merge_json_mcp_config(Some(no_servers), "netground", bin, "antigravity", None).unwrap();
        let added_val: Value = serde_json::from_str(&added).unwrap();
        assert_eq!(added_val["user"], "alice");
        assert_eq!(
            added_val["mcpServers"]["netground"]["args"],
            serde_json::json!([
                "mcp",
                "serve",
                "--transport",
                "stdio",
                "--agent",
                "antigravity"
            ])
        );

        // Rejects malformed JSON
        assert!(matches!(
            merge_json_mcp_config(Some("{not valid json"), "netground", bin, "claude", None),
            Err(McpError::Protocol(_))
        ));

        // Rejects non-object root
        assert!(matches!(
            merge_json_mcp_config(Some("[]"), "netground", bin, "claude", None),
            Err(McpError::Protocol(_))
        ));

        // Rejects non-object mcpServers
        assert!(matches!(
            merge_json_mcp_config(
                Some(r#"{"mcpServers": ["bad"]}"#),
                "netground",
                bin,
                "claude",
                None
            ),
            Err(McpError::Protocol(_))
        ));
        assert!(matches!(
            merge_json_mcp_config(
                Some(r#"{"mcpServers": null}"#),
                "netground",
                bin,
                "claude",
                None
            ),
            Err(McpError::Protocol(_))
        ));

        // Rejects invalid server_name and invalid agent_id
        assert!(merge_json_mcp_config(None, "", bin, "claude", None).is_err());
        assert!(merge_json_mcp_config(None, "bad name!", bin, "claude", None).is_err());
        assert!(merge_json_mcp_config(None, "netground", bin, "bad/agent", None).is_err());
    }
}
