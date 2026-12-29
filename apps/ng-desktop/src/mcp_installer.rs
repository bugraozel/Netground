//! Discover, verify, and configure the local MCP clients supported by Netground.

use std::env;
use std::fs::{self, File};
use std::io::{self, Read as _, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;

use ng_mcp::{generate_client_config, merge_json_mcp_config, McpClientKind, DESKTOP_APPROVAL_FILE};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tempfile::NamedTempFile;
use thiserror::Error;
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::Command;
use tokio::time::timeout;
use toml_edit::{DocumentMut, Item, Table};
use uuid::Uuid;
use zeroize::Zeroizing;

const SERVER_NAME: &str = "netground";
const MAX_CONFIG_BYTES: u64 = 4 * 1024 * 1024;
const MAX_DISCOVERY_BYTES: u64 = 16 * 1024;
const MAX_REPLY_BYTES: u64 = 64 * 1024;
const STDIO_TIMEOUT: Duration = Duration::from_secs(8);
const IPC_TIMEOUT: Duration = Duration::from_secs(2);
static CONFIG_WRITE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Error)]
pub enum McpInstallError {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("no local installation detected for {0}")]
    ClientNotFound(McpClientKind),
    #[error("ng executable not found. Supply its absolute path or add it to PATH.")]
    BinaryNotFound,
    #[error("MCP configuration is invalid: {0}")]
    InvalidConfig(&'static str),
    #[error("MCP configuration changed. Review the latest file before retrying.")]
    ConfigChanged,
    #[error("Netground entry is absent or differs from the entry this profile installs.")]
    UnmanagedEntry,
    #[error("MCP configuration lock is unavailable")]
    LockUnavailable,
}

/// Whether the written entry can start the local MCP server, and whether
/// the running desktop accepts approval IPC connections.
#[derive(Debug, Serialize)]
pub struct McpInstallResult {
    pub client: McpClientKind,
    pub config_path: PathBuf,
    pub backup_path: Option<PathBuf>,
    pub binary: PathBuf,
    pub stdio_ready: bool,
    pub ipc_ready: bool,
}

pub async fn detect_and_install_mcp_client(
    client: McpClientKind,
    ng_binary: Option<&Path>,
    data_dir: &Path,
    reviewed_path: &Path,
) -> Result<McpInstallResult, McpInstallError> {
    let ng_binary = ng_binary.map(Path::to_owned);
    let data_dir = std::path::absolute(data_dir)?;
    let io_dir = data_dir.clone();
    let reviewed_path = reviewed_path.to_owned();
    let (binary, config_path, backup_path) = tokio::task::spawn_blocking(move || {
        let config_path = detect_config(client)?;
        if config_path != reviewed_path {
            return Err(McpInstallError::ConfigChanged);
        }
        let binary = resolve_binary(ng_binary.as_deref())?;
        let backup_path = install_mcp_config(client, &config_path, &binary, &io_dir)?;
        Ok::<_, McpInstallError>((binary, config_path, backup_path))
    })
    .await
    .map_err(io::Error::other)??;

    let (stdio_ready, ipc_ready) = tokio::join!(
        probe_stdio(&binary, client, &data_dir),
        probe_approval_bridge(&data_dir)
    );
    Ok(McpInstallResult {
        client,
        config_path,
        backup_path,
        binary,
        stdio_ready,
        ipc_ready,
    })
}

#[derive(Debug, Serialize)]
pub struct McpConfigPreview {
    pub config_path: PathBuf,
    pub backup_directory: Option<PathBuf>,
}

pub fn preview_mcp_config(client: McpClientKind) -> Result<McpConfigPreview, McpInstallError> {
    let config_path = detect_config(client)?;
    let backup_directory =
        read_config(&config_path)?.and_then(|_| config_path.parent().map(Path::to_owned));
    Ok(McpConfigPreview {
        config_path,
        backup_directory,
    })
}

pub fn disconnect_mcp_client(
    client: McpClientKind,
    ng_binary: Option<&Path>,
    data_dir: &Path,
    reviewed_path: &Path,
) -> Result<PathBuf, McpInstallError> {
    let config = detect_config(client)?;
    if config != reviewed_path {
        return Err(McpInstallError::ConfigChanged);
    }
    let binary = match ng_binary {
        Some(path) if path.is_absolute() => path.to_owned(),
        _ => resolve_binary(ng_binary)?,
    };
    disconnect_mcp_config(client, &config, &binary, &std::path::absolute(data_dir)?)
}

fn detect_config(client: McpClientKind) -> Result<PathBuf, McpInstallError> {
    let home = env::var_os("USERPROFILE")
        .or_else(|| env::var_os("HOME"))
        .map(PathBuf::from);
    let path = match client {
        McpClientKind::Claude => {
            let code = home.as_ref().map(|dir| dir.join(".claude.json"));
            let desktop = if cfg!(windows) {
                env::var_os("APPDATA")
                    .map(PathBuf::from)
                    .map(|dir| dir.join("Claude").join("claude_desktop_config.json"))
            } else if cfg!(target_os = "macos") {
                home.as_ref().map(|dir| {
                    dir.join("Library/Application Support/Claude/claude_desktop_config.json")
                })
            } else {
                None
            };
            code.filter(|path| path.is_file())
                .or_else(|| desktop.filter(|path| existing_client_dir(path)))
                .or_else(|| {
                    home.as_ref()
                        .filter(|dir| dir.join(".claude").is_dir())
                        .map(|dir| dir.join(".claude.json"))
                })
        }
        McpClientKind::Codex => env::var_os("CODEX_HOME")
            .map(PathBuf::from)
            .or_else(|| home.as_ref().map(|dir| dir.join(".codex")))
            .map(|dir| dir.join("config.toml"))
            .filter(|path| existing_client_dir(path)),
        McpClientKind::Antigravity => home.as_deref().and_then(antigravity_config),
        McpClientKind::Generic => None,
    };
    path.ok_or(McpInstallError::ClientNotFound(client))
}

fn antigravity_config(home: &Path) -> Option<PathBuf> {
    let gemini = home.join(".gemini");
    ["config", "antigravity"]
        .into_iter()
        .map(|dir| gemini.join(dir).join("mcp_config.json"))
        .find(|path| existing_client_dir(path))
}

fn existing_client_dir(path: &Path) -> bool {
    path.parent().is_some_and(Path::is_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn antigravity_prefers_current_config_directory_with_legacy_fallback() {
        let home = tempfile::tempdir().unwrap();
        assert_eq!(antigravity_config(home.path()), None);

        let legacy = home.path().join(".gemini/antigravity/mcp_config.json");
        fs::create_dir_all(legacy.parent().unwrap()).unwrap();
        assert_eq!(antigravity_config(home.path()), Some(legacy));

        let current = home.path().join(".gemini/config/mcp_config.json");
        fs::create_dir_all(current.parent().unwrap()).unwrap();
        assert_eq!(antigravity_config(home.path()), Some(current));
    }
}

fn resolve_binary(supplied: Option<&Path>) -> Result<PathBuf, McpInstallError> {
    if let Some(path) = supplied {
        if path.is_absolute() && path.is_file() {
            return Ok(path.to_owned());
        }
        return Err(McpInstallError::BinaryNotFound);
    }

    let name = format!("ng{}", env::consts::EXE_SUFFIX);
    if let Some(binary) = env::current_exe().ok().and_then(|exe| {
        exe.parent()
            .map(|dir| dir.join(&name))
            .filter(|path| path.is_file())
    }) {
        return Ok(binary);
    }
    env::var_os("PATH")
        .as_deref()
        .into_iter()
        .flat_map(env::split_paths)
        .filter(|dir| dir.is_absolute())
        .map(|dir| dir.join(&name))
        .find(|path| path.is_file())
        .ok_or(McpInstallError::BinaryNotFound)
}

fn read_config(path: &Path) -> Result<Option<String>, McpInstallError> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    if !metadata.is_file() {
        return Err(McpInstallError::InvalidConfig("expected a regular file"));
    }
    let mut bytes = Vec::new();
    File::open(path)?
        .take(MAX_CONFIG_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_CONFIG_BYTES {
        return Err(McpInstallError::InvalidConfig("file exceeds 4 MiB"));
    }
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| McpInstallError::InvalidConfig("file must be UTF-8"))
}

fn merge_toml(original: &str, binary: &Path, data_dir: &Path) -> Result<String, McpInstallError> {
    let mut doc: DocumentMut = original
        .parse()
        .map_err(|_| McpInstallError::InvalidConfig("malformed TOML"))?;
    let snippet = generate_client_config(McpClientKind::Codex, binary, Some(data_dir));
    let mut generated: DocumentMut = snippet
        .snippet
        .parse()
        .map_err(|_| McpInstallError::InvalidConfig("could not generate TOML entry"))?;
    let entry = generated["mcp_servers"]
        .as_table_mut()
        .and_then(|servers| servers.remove(SERVER_NAME))
        .ok_or(McpInstallError::InvalidConfig(
            "could not generate TOML entry",
        ))?;
    let servers = doc
        .as_table_mut()
        .entry("mcp_servers")
        .or_insert_with(|| Item::Table(Table::new()));
    servers
        .as_table_like_mut()
        .ok_or(McpInstallError::InvalidConfig(
            "mcp_servers must be a table",
        ))?
        .insert(SERVER_NAME, entry);
    Ok(doc.to_string())
}

/// Merge just the Netground entry, preserve the original bytes in a private
/// timestamped backup, and replace the original path atomically.
pub fn install_mcp_config(
    client: McpClientKind,
    config: &Path,
    binary: &Path,
    data_dir: &Path,
) -> Result<Option<PathBuf>, McpInstallError> {
    let _guard = CONFIG_WRITE_LOCK
        .lock()
        .map_err(|_| McpInstallError::LockUnavailable)?;
    let previous = read_config(config)?;
    let original = previous.as_deref().unwrap_or_default();
    let (bom, document) = match original.strip_prefix('\u{feff}') {
        Some(document) => ("\u{feff}", document),
        None => ("", original),
    };
    let merged = match client {
        McpClientKind::Codex => merge_toml(document, binary, data_dir)?,
        McpClientKind::Claude | McpClientKind::Antigravity => merge_json_mcp_config(
            Some(document),
            SERVER_NAME,
            binary,
            client.agent_id(),
            Some(data_dir),
        )
        .map_err(|_| McpInstallError::InvalidConfig("malformed JSON or mcpServers"))?,
        McpClientKind::Generic => return Err(McpInstallError::ClientNotFound(client)),
    };
    let merged = format!("{bom}{merged}");
    if previous.as_deref() == Some(&merged) {
        return Ok(None);
    }
    replace_config(config, previous, &merged)
}

/// Remove a generated entry only when it still matches this profile.
pub fn disconnect_mcp_config(
    client: McpClientKind,
    config: &Path,
    binary: &Path,
    data_dir: &Path,
) -> Result<PathBuf, McpInstallError> {
    let _guard = CONFIG_WRITE_LOCK
        .lock()
        .map_err(|_| McpInstallError::LockUnavailable)?;
    let previous = read_config(config)?.ok_or(McpInstallError::UnmanagedEntry)?;
    let (bom, document) = match previous.strip_prefix('\u{feff}') {
        Some(document) => ("\u{feff}", document),
        None => ("", previous.as_str()),
    };
    let updated = match client {
        McpClientKind::Codex => {
            let mut doc: DocumentMut = document
                .parse()
                .map_err(|_| McpInstallError::InvalidConfig("malformed TOML"))?;
            let generated: DocumentMut = merge_toml("", binary, data_dir)?
                .parse()
                .map_err(|_| McpInstallError::InvalidConfig("could not generate TOML entry"))?;
            let entries = doc
                .get_mut("mcp_servers")
                .and_then(Item::as_table_like_mut)
                .ok_or(McpInstallError::UnmanagedEntry)?;
            let entry = entries
                .get(SERVER_NAME)
                .ok_or(McpInstallError::UnmanagedEntry)?;
            if entry.to_string() != generated["mcp_servers"][SERVER_NAME].to_string() {
                return Err(McpInstallError::UnmanagedEntry);
            }
            entries.remove(SERVER_NAME);
            doc.to_string()
        }
        McpClientKind::Claude | McpClientKind::Antigravity => {
            let mut doc: Value = serde_json::from_str(document)
                .map_err(|_| McpInstallError::InvalidConfig("malformed JSON"))?;
            let generated =
                merge_json_mcp_config(None, SERVER_NAME, binary, client.agent_id(), Some(data_dir))
                    .map_err(|_| McpInstallError::InvalidConfig("could not generate JSON entry"))?;
            let generated: Value = serde_json::from_str(&generated)
                .map_err(|_| McpInstallError::InvalidConfig("could not generate JSON entry"))?;
            let entries = doc
                .get_mut("mcpServers")
                .and_then(Value::as_object_mut)
                .ok_or(McpInstallError::UnmanagedEntry)?;
            if entries.get(SERVER_NAME) != Some(&generated["mcpServers"][SERVER_NAME]) {
                return Err(McpInstallError::UnmanagedEntry);
            }
            entries.remove(SERVER_NAME);
            serde_json::to_string_pretty(&doc).map_err(io::Error::other)?
        }
        McpClientKind::Generic => return Err(McpInstallError::ClientNotFound(client)),
    };
    replace_config(config, Some(previous), &format!("{bom}{updated}"))?
        .ok_or(McpInstallError::UnmanagedEntry)
}

fn replace_config(
    config: &Path,
    previous: Option<String>,
    updated: &str,
) -> Result<Option<PathBuf>, McpInstallError> {
    let parent = config
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut replacement = NamedTempFile::new_in(parent)?;
    replacement.write_all(updated.as_bytes())?;
    replacement.as_file().sync_all()?;

    let backup = if let Some(bytes) = previous.as_deref() {
        let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%S%.3fZ");
        let mut name = config
            .file_name()
            .ok_or(McpInstallError::InvalidConfig("file name is missing"))?
            .to_owned();
        name.push(format!(".{stamp}.{}.bak", Uuid::new_v4()));
        let backup = parent.join(name);
        let mut temp_backup = NamedTempFile::new_in(parent)?;
        temp_backup.write_all(bytes.as_bytes())?;
        temp_backup.as_file().sync_all()?;
        temp_backup
            .persist_noclobber(&backup)
            .map_err(|error| error.error)?;
        Some(backup)
    } else {
        None
    };

    // This also catches config changes by clients that do not share our lock.
    if read_config(config)? != previous {
        return Err(McpInstallError::ConfigChanged);
    }
    replacement.persist(config).map_err(|error| error.error)?;
    Ok(backup)
}

#[derive(Deserialize)]
struct ApprovalAddress {
    addr: SocketAddr,
    pid: u32,
}

/// A live bridge responds with a bearer challenge. Probe without sending
/// credential material or enqueuing a synthetic human approval.
pub async fn probe_approval_bridge(data_dir: &Path) -> bool {
    async fn probe(data_dir: &Path) -> Option<()> {
        let path = data_dir.join(DESKTOP_APPROVAL_FILE);
        if !tokio::fs::symlink_metadata(&path).await.ok()?.is_file() {
            return None;
        }
        let mut descriptor = Zeroizing::new(Vec::new());
        tokio::fs::File::open(path)
            .await
            .ok()?
            .take(MAX_DISCOVERY_BYTES + 1)
            .read_to_end(&mut descriptor)
            .await
            .ok()?;
        if descriptor.len() as u64 > MAX_DISCOVERY_BYTES {
            return None;
        }
        let address = serde_json::from_slice::<ApprovalAddress>(&descriptor).ok()?;
        if address.pid != std::process::id()
            || !address.addr.ip().is_loopback()
            || address.addr.port() == 0
        {
            return None;
        }
        let response = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .ok()?
            .post(format!("http://{}/v1/approval/request", address.addr))
            .send()
            .await
            .ok()?;
        (response.status() == reqwest::StatusCode::UNAUTHORIZED
            && response
                .headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .is_some_and(|v| v == "Bearer"))
        .then_some(())
    }
    matches!(timeout(IPC_TIMEOUT, probe(data_dir)).await, Ok(Some(())))
}

async fn probe_stdio(binary: &Path, client: McpClientKind, data_dir: &Path) -> bool {
    async fn handshake(binary: &Path, client: McpClientKind, data_dir: &Path) -> Option<()> {
        let mut command = Command::new(binary);
        command
            .args([
                "mcp",
                "serve",
                "--transport",
                "stdio",
                "--agent",
                client.agent_id(),
                "--data-dir",
            ])
            .arg(data_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true);
        #[cfg(windows)]
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW

        let mut child = command.spawn().ok()?;
        let mut stdin = child.stdin.take()?;
        let stdout = child.stdout.take()?;
        let initialize = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": ng_mcp::MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "Netground Desktop", "version": env!("CARGO_PKG_VERSION") }
            }
        });
        stdin
            .write_all(format!("{initialize}\n").as_bytes())
            .await
            .ok()?;
        stdin.flush().await.ok()?;

        let mut reply = Vec::new();
        BufReader::new(stdout)
            .take(MAX_REPLY_BYTES + 1)
            .read_until(b'\n', &mut reply)
            .await
            .ok()?;
        if reply.len() as u64 > MAX_REPLY_BYTES || !reply.ends_with(b"\n") {
            return None;
        }
        let reply: Value = serde_json::from_slice(&reply).ok()?;
        (reply["jsonrpc"] == "2.0"
            && reply["id"] == 1
            && reply["result"]["protocolVersion"] == ng_mcp::MCP_PROTOCOL_VERSION
            && reply["result"]["serverInfo"]["name"] == "netground-mcp")
            .then_some(())
    }
    matches!(
        timeout(STDIO_TIMEOUT, handshake(binary, client, data_dir)).await,
        Ok(Some(()))
    )
}
