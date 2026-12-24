//! Executable entrypoint for the Netground developer CLI (`ng`).

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use ng_cli::{execute_cli, Cli, CliContext, Command, McpCommand, McpTransportArg, TtyApprovalGate};
use ng_core::{DenyAllGate, HumanApprovalGate, OsKeyringVault};

fn default_data_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("NG_DATA_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    if let Some(local_app_data) = std::env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(local_app_data).join("netground");
    }
    if let Some(xdg) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("netground");
    }
    if let Some(user_profile) = std::env::var_os("USERPROFILE").filter(|v| !v.is_empty()) {
        return PathBuf::from(user_profile).join(".netground");
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(home).join(".netground");
    }
    PathBuf::from(".netground")
}

fn env_server_url() -> Option<String> {
    std::env::var("NG_SERVER")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

#[tokio::main]
async fn main() -> ExitCode {
    let mut cli = Cli::parse();
    if cli.server.is_none() {
        cli.server = env_server_url();
    }

    let is_stdio_mcp = matches!(
        &cli.command,
        Command::Mcp {
            command: McpCommand::Serve(args)
        } if args.transport == McpTransportArg::Stdio
    );
    let approval_gate: Arc<dyn HumanApprovalGate> = if is_stdio_mcp {
        // In stdio mode, stdin is exclusively owned by JSON-RPC framing — never share it with
        // TtyApprovalGate. Fail closed with DenyAllGate until Phase 3 desktop IPC approvals land.
        eprintln!(
            "netground-mcp: stdio transport owns stdin; WriteGuarded calls fail closed (DenyAllGate) until Phase 3 desktop IPC approvals — use --transport http for TTY approvals"
        );
        Arc::new(DenyAllGate)
    } else {
        Arc::new(TtyApprovalGate::stdin_stderr())
    };

    let ctx = CliContext {
        default_data_dir: default_data_dir(),
        vault: Arc::new(OsKeyringVault::default()),
        approval_gate,
        passphrase_provider: None,
    };

    match execute_cli(cli, &ctx).await {
        Ok(output) => {
            if !output.is_empty() {
                println!("{output}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
