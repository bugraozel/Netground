//! Library entrypoints for the Netground developer CLI (`ng`).

pub mod commands;
pub mod tty_gate;

pub use commands::{
    execute_cli, Cli, CliContext, CliError, Command, McpCommand, McpTransportArg,
    PassphraseProvider,
};
pub use tty_gate::{format_approval_action, sanitize_terminal_text, TtyApprovalGate};
