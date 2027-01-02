//! `clap` command definitions and handlers delegating to [`NetgroundClient`].

use std::io::{self, IsTerminal as _, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use chrono::Utc;
use clap::{Args, Parser, Subcommand, ValueEnum};
use ng_core::{
    CoreError, DecryptedFeedItem, HumanApprovalGate, LocalStore, MemberInviteBundle,
    NetgroundClient, RepoPolicyPatch, SecretVault,
};
use ng_crypto::{CodeHistoryPolicy, RepoPolicy, Role, SocialHistoryPolicy};
use ng_mcp::{
    bind_http_mcp_server, generate_client_config, merge_json_mcp_config, normalize_agent_id,
    serve_stdio, AgentTier, AuditDecision, EncryptedAuditLog, HttpMcpConfig, McpClientKind,
    McpError, McpPolicyStore, McpRouter, DEFAULT_MCP_SERVER_NAME,
};
use ng_social::SocialEventKind;
use ng_sync::{validate_server_url, HttpWsTransport, SyncError, SyncTransport as _};
use ng_vcs as _;
use thiserror::Error;
use uuid::Uuid;
use zeroize::Zeroizing;

mod p2p;
pub use p2p::{P2pCommand, PeerCommand};

const CONFIG_FILE_NAME: &str = "config.json";
const RECOVERY_PASSPHRASE_ENV: &str = "NG_RECOVERY_PASSPHRASE";

/// Errors returned by CLI argument resolution, local config I/O, or `ng-core` operations.
#[derive(Debug, Error)]
pub enum CliError {
    #[error(transparent)]
    P2p(#[from] ng_p2p::P2pError),
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error(transparent)]
    Mcp(#[from] McpError),
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("missing server URL: run `ng identity init --server <url>` or pass `--server <url>`")]
    MissingServerUrl,
    #[error("invalid server URL: {0}")]
    InvalidServerUrl(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("unsupported option: {0}")]
    Unsupported(String),
}

/// Passphrase supplier callback returning a zeroizing Recovery Kit passphrase.
pub type PassphraseProvider = Arc<dyn Fn() -> Result<Zeroizing<String>, CliError> + Send + Sync>;

/// Injectable runtime dependencies allowing tests to run full CLI commands with `MemoryVault`.
pub struct CliContext {
    pub default_data_dir: PathBuf,
    pub vault: Arc<dyn SecretVault>,
    pub approval_gate: Arc<dyn HumanApprovalGate>,
    pub passphrase_provider: Option<PassphraseProvider>,
}

impl std::fmt::Debug for CliContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CliContext")
            .field("default_data_dir", &self.default_data_dir)
            .field("vault", &"<SecretVault>")
            .field("approval_gate", &"<HumanApprovalGate>")
            .field(
                "passphrase_provider",
                &self.passphrase_provider.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
}

/// Netground Zero-Knowledge Hybrid-PQC developer CLI (`ng`).
#[derive(Debug, Parser)]
#[command(name = "ng", version, about = "Netground Zero-Knowledge E2EE VCS CLI")]
pub struct Cli {
    /// Bind P2P endpoints to IPv4 loopback only and disable relays.
    #[arg(long, global = true)]
    pub p2p_loopback: bool,
    /// Override local Netground data directory (defaults to OS data dir or $NG_DATA_DIR).
    #[arg(long, global = true)]
    pub data_dir: Option<PathBuf>,

    /// Override configured Zero-Knowledge server URL (defaults to config.json or $NG_SERVER).
    #[arg(long, global = true)]
    pub server: Option<String>,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Manage serverless encrypted repository replication.
    P2p {
        /// Local P2P repository.
        #[arg(long, global = true, default_value = ".")]
        path: PathBuf,
        #[command(subcommand)]
        command: P2pCommand,
    },
    /// Manage local hybrid-PQC identity, public invite bundles, and Recovery Kits.
    Identity {
        #[command(subcommand)]
        command: IdentityCommand,
    },
    /// Initialize or inspect/update encrypted repository policy.
    Repo {
        #[command(subcommand)]
        command: RepoCommand,
    },
    /// Invite a teammate by their exported public bundle JSON file.
    Invite(InviteArgs),
    /// Compute the symmetric Safety Number against a teammate's public bundle.
    Verify(VerifyArgs),
    /// Clone an encrypted Netground repository into a local directory.
    Clone(CloneArgs),
    /// Encrypt and push Git objects + manifest, with optional `"knk güncelledim"` ping.
    Push(PushArgs),
    /// Fetch and cryptographically verify remote epochs, objects, and team feed.
    Fetch(PathArgs),
    /// Fetch remote updates and check out the default branch into the working tree.
    Pull(PullArgs),
    /// Send an encrypted commit ping or chat note to the team feed.
    Ping(PingArgs),
    /// Display the decrypted, verified team feed and `state_root_fingerprint`.
    Feed(PathArgs),
    /// Manage repository membership.
    Member {
        #[command(subcommand)]
        command: MemberCommand,
    },
    /// Create server snapshots and export/restore offline `.ngbak` cold backups.
    Backup {
        #[command(subcommand)]
        command: BackupCommand,
    },
    /// Serve the local policy-gated MCP server, manage agent policies, audit logs, and client configs.
    Mcp {
        #[command(subcommand)]
        command: McpCommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum IdentityCommand {
    /// Generate a fresh root + device hybrid-PQC identity and register with `ng-server`.
    Init(IdentityInitArgs),
    /// Export this user's public invite bundle as JSON.
    ExportBundle(OutPathArgs),
    /// Seal `UserRootIdentity` into an Argon2id-encrypted Recovery Kit file.
    ExportRecovery(ExportRecoveryArgs),
}

#[derive(Debug, Subcommand)]
pub enum RepoCommand {
    /// Initialize a new encrypted Netground repository and create epoch 0.
    Init(RepoInitArgs),
    /// Show or rotate the repository's history and strict-signing policy.
    Policy(RepoPolicyArgs),
}

#[derive(Debug, Subcommand)]
pub enum MemberCommand {
    /// Revoke an active member by their 64-character hex `pubkey_hash` and rotate epoch keys.
    Revoke(RevokeArgs),
}

#[derive(Debug, Subcommand)]
pub enum BackupCommand {
    /// Record an immutable server snapshot pointer with an encrypted label.
    Snapshot(SnapshotArgs),
    /// Export a self-contained PQC-signed `.ngbak` cold backup archive.
    Export(BackupExportArgs),
    /// Restore a `.ngbak` cold backup offline using any active member's Recovery Kit.
    Restore(BackupRestoreArgs),
}

#[derive(Debug, Subcommand)]
pub enum McpCommand {
    /// Start the local-only MCP server over stdio (default) or loopback HTTP/SSE.
    Serve(McpServeArgs),
    /// Print (or safely write/merge into --out) an MCP client configuration snippet with zero secrets.
    Config(McpConfigArgs),
    /// Manage per-agent, per-repository MCP authorization grants.
    Policy {
        #[command(subcommand)]
        command: McpPolicyCommand,
    },
    /// Decrypt, verify, and display sanitized MCP audit log entries.
    Audit(McpAuditArgs),
}

#[derive(Debug, Subcommand)]
pub enum McpPolicyCommand {
    /// Grant or update an agent's access tier on a tracked repository.
    Grant(McpPolicyGrantArgs),
    /// Revoke an agent's access grant on a tracked repository.
    Revoke(McpPolicyRevokeArgs),
    /// List configured per-agent repository grants.
    List(McpPolicyListArgs),
}

#[derive(Debug, Args)]
pub struct McpServeArgs {
    /// MCP transport (`stdio` or loopback-only `http`).
    #[arg(long, value_enum, default_value_t = McpTransportArg::Stdio)]
    pub transport: McpTransportArg,
    /// Loopback TCP port for `--transport http` (`0` selects an ephemeral port).
    #[arg(long, default_value_t = 0)]
    pub port: u16,
    /// Calling agent identifier checked against `mcp_policy.json`.
    #[arg(long, default_value = "default")]
    pub agent: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum McpTransportArg {
    Stdio,
    Http,
}

#[derive(Debug, Args)]
pub struct McpConfigArgs {
    /// Target MCP client format.
    #[arg(long, value_enum)]
    pub client: McpClientArg,
    /// Optional output path to write or safely merge the generated config snippet into.
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum McpClientArg {
    Claude,
    Codex,
    Antigravity,
    Generic,
}

impl From<McpClientArg> for McpClientKind {
    fn from(value: McpClientArg) -> Self {
        match value {
            McpClientArg::Claude => Self::Claude,
            McpClientArg::Codex => Self::Codex,
            McpClientArg::Antigravity => Self::Antigravity,
            McpClientArg::Generic => Self::Generic,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum AgentTierArg {
    Read,
    Draft,
    WriteGuarded,
    ProjectFull,
}

impl From<AgentTierArg> for AgentTier {
    fn from(value: AgentTierArg) -> Self {
        match value {
            AgentTierArg::Read => Self::Read,
            AgentTierArg::Draft => Self::Draft,
            AgentTierArg::WriteGuarded => Self::WriteGuarded,
            AgentTierArg::ProjectFull => Self::ProjectFull,
        }
    }
}

#[derive(Debug, Args)]
pub struct McpPolicyGrantArgs {
    /// Agent identifier (lowercase ASCII `[a-z0-9._-]`).
    #[arg(long)]
    pub agent: String,
    /// Tracked repository UUID or local repository path.
    #[arg(long)]
    pub repo: String,
    /// Project access tier. `project-full` skips approval unless the project requires it.
    #[arg(long, value_enum)]
    pub tier: AgentTierArg,
}

#[derive(Debug, Args)]
pub struct McpPolicyRevokeArgs {
    /// Agent identifier.
    #[arg(long)]
    pub agent: String,
    /// Tracked repository UUID or local repository path.
    #[arg(long)]
    pub repo: String,
}

#[derive(Debug, Args)]
pub struct McpPolicyListArgs {
    /// Optional agent identifier filter.
    #[arg(long)]
    pub agent: Option<String>,
}

#[derive(Debug, Args)]
pub struct McpAuditArgs {
    /// Maximum number of most-recent audit entries to display.
    #[arg(long)]
    pub limit: Option<usize>,
}

#[derive(Debug, Args)]
pub struct IdentityInitArgs {
    /// Generate an offline identity without server registration.
    #[arg(long, conflicts_with_all = ["invite_code", "allow_insecure_http", "server"])]
    pub p2p: bool,
    /// Zero-Knowledge `ng-server` base URL (can also be supplied via global `--server`).
    #[arg(long)]
    pub server: Option<String>,
    /// Optional server registration invite code.
    #[arg(long)]
    pub invite_code: Option<String>,
    /// Explicitly allow plaintext `http://` for a non-loopback server (local development only).
    #[arg(long)]
    pub allow_insecure_http: bool,
}

#[derive(Debug, Args)]
pub struct OutPathArgs {
    /// Output file path.
    #[arg(long)]
    pub out: PathBuf,
}

#[derive(Debug, Args)]
pub struct ExportRecoveryArgs {
    /// Output Recovery Kit file path.
    #[arg(long)]
    pub out: PathBuf,
}

#[derive(Debug, Args)]
pub struct RepoInitArgs {
    /// Initialize a serverless P2P repository.
    #[arg(long)]
    pub p2p: bool,
    /// Encrypted repository name (stored only inside AEAD-encrypted manifests).
    pub name: String,
    /// Local repository directory path.
    #[arg(long, default_value = ".")]
    pub path: PathBuf,
    /// Social history visibility policy for future invited members.
    #[arg(long, value_enum, default_value_t = SocialHistoryArg::FromJoin)]
    pub social_history: SocialHistoryArg,
    /// Code history visibility policy for future invited members.
    #[arg(long, value_enum, default_value_t = CodeHistoryArg::Full)]
    pub code_history: CodeHistoryArg,
    /// Enable Strict Signing Mode (`strict_human_presence = true`).
    #[arg(long)]
    pub strict: bool,
}

#[derive(Debug, Args)]
pub struct RepoPolicyArgs {
    /// Local repository directory path.
    #[arg(long, default_value = ".")]
    pub path: PathBuf,
    /// Social history visibility policy.
    #[arg(long, value_enum)]
    pub social_history: Option<SocialHistoryArg>,
    /// Code history visibility policy.
    #[arg(long, value_enum)]
    pub code_history: Option<CodeHistoryArg>,
    /// Toggle Strict Signing Mode (`on` or `off`).
    #[arg(long, value_enum)]
    pub strict: Option<OnOff>,
}

#[derive(Debug, Args)]
pub struct InviteArgs {
    /// Path to teammate's exported public bundle JSON file.
    pub member_bundle_path: PathBuf,
    /// Repository role to grant to the invited member.
    #[arg(long, value_enum)]
    pub role: RoleArg,
    /// Local repository directory path.
    #[arg(long, default_value = ".")]
    pub path: PathBuf,
    /// Assert that social history is granted (requires repo policy `--social-history full`).
    #[arg(long)]
    pub grant_social_history: bool,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Path to teammate's exported public bundle JSON file.
    pub member_bundle_path: PathBuf,
}

#[derive(Debug, Args)]
pub struct CloneArgs {
    /// Clone from a pinned repository ticket.
    #[arg(long)]
    pub p2p: bool,
    /// Server repository UUID or, with --p2p, a repository ticket.
    pub source: String,
    /// Destination directory path.
    pub dir: PathBuf,
}

#[derive(Debug, Args)]
pub struct PushArgs {
    /// Optional `"knk güncelledim"` commit ping message sent after pushing.
    #[arg(short = 'm', long = "message")]
    pub message: Option<String>,
    /// Local repository directory path.
    #[arg(long, default_value = ".")]
    pub path: PathBuf,
}

#[derive(Debug, Args)]
pub struct PullArgs {
    #[arg(long, default_value = ".")]
    pub path: PathBuf,
    /// Choose an explicit P2P tracking ref from the output of fetch.
    #[arg(long)]
    pub remote_ref: Option<String>,
}

#[derive(Debug, Args)]
pub struct PathArgs {
    /// Local repository directory path.
    #[arg(long, default_value = ".")]
    pub path: PathBuf,
}

#[derive(Debug, Args)]
pub struct PingArgs {
    /// Encrypted message to post to the team feed.
    pub message: String,
    /// Optional Git commit OID to attach (posts a CommitPing instead of a ChatNote).
    #[arg(long)]
    pub commit: Option<String>,
    /// Local repository directory path.
    #[arg(long, default_value = ".")]
    pub path: PathBuf,
}

#[derive(Debug, Args)]
pub struct RevokeArgs {
    /// 64-character hex `pubkey_hash` of the member to revoke.
    pub pubkey_hash: String,
    /// Local repository directory path.
    #[arg(long, default_value = ".")]
    pub path: PathBuf,
}

#[derive(Debug, Args)]
pub struct SnapshotArgs {
    /// Encrypted snapshot label.
    #[arg(long, default_value = "snapshot")]
    pub label: String,
    /// Local repository directory path.
    #[arg(long, default_value = ".")]
    pub path: PathBuf,
}

#[derive(Debug, Args)]
pub struct BackupExportArgs {
    /// Output `.ngbak` archive path.
    #[arg(long)]
    pub out: PathBuf,
    /// Local repository directory path.
    #[arg(long, default_value = ".")]
    pub path: PathBuf,
}

#[derive(Debug, Args)]
pub struct BackupRestoreArgs {
    /// Path to `.ngbak` cold backup archive.
    pub file: PathBuf,
    /// Active member's Recovery Kit. Required for v1. V2 defaults to the local identity.
    #[arg(long)]
    pub recovery: Option<PathBuf>,
    /// Target directory for the restored repository.
    #[arg(long = "to")]
    pub to: PathBuf,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum SocialHistoryArg {
    FromJoin,
    Full,
}

impl From<SocialHistoryArg> for SocialHistoryPolicy {
    fn from(value: SocialHistoryArg) -> Self {
        match value {
            SocialHistoryArg::FromJoin => Self::FromJoin,
            SocialHistoryArg::Full => Self::Full,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum CodeHistoryArg {
    Full,
    FreshBaseline,
}

impl From<CodeHistoryArg> for CodeHistoryPolicy {
    fn from(value: CodeHistoryArg) -> Self {
        match value {
            CodeHistoryArg::Full => Self::Full,
            CodeHistoryArg::FreshBaseline => Self::FreshBaseline,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum RoleArg {
    Admin,
    Member,
    ReadOnly,
}

impl From<RoleArg> for Role {
    fn from(value: RoleArg) -> Self {
        match value {
            RoleArg::Admin => Self::Admin,
            RoleArg::Member => Self::Member,
            RoleArg::ReadOnly => Self::ReadOnly,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum OnOff {
    On,
    Off,
}

/// Execute a parsed [`Cli`] command using `ctx` and return formatted human-readable output.
///
/// For `ng mcp serve --transport stdio`, callers MUST ensure `ctx.approval_gate` does not read
/// from process `stdin` (the `ng` binary passes `DenyAllGate` automatically; Phase 3 desktop IPC
/// will unlock interactive `stdio` approvals).
pub async fn execute_cli(cli: Cli, ctx: &CliContext) -> Result<String, CliError> {
    let explicit_data_dir = cli.data_dir.clone();
    let data_dir = cli.data_dir.unwrap_or_else(|| ctx.default_data_dir.clone());
    let global_server = cli.server;

    if p2p::handles(&cli.command)? {
        return p2p::execute(cli.command, ctx, &data_dir, cli.p2p_loopback).await;
    }
    match cli.command {
        Command::P2p { .. } => unreachable!("handled above"),
        Command::Identity { command } => match command {
            IdentityCommand::Init(args) => {
                let explicit_server = args.server.or(global_server);
                let (raw_server, allow_insecure_http) = match explicit_server {
                    Some(s) => (s, args.allow_insecure_http),
                    None => {
                        let (saved_url, saved_allow) = load_server_config(&data_dir)?;
                        (saved_url, args.allow_insecure_http || saved_allow)
                    }
                };
                let server_url =
                    normalize_server_url_with_policy(&raw_server, allow_insecure_http)?;
                let client = build_client(&server_url, allow_insecure_http, ctx, &data_dir)?;
                let (bundle, _root) = client.init_identity(args.invite_code.as_deref()).await?;
                save_server_config(&data_dir, &server_url, allow_insecure_http)?;
                Ok(format!(
                    "identity initialized\nserver_url: {server_url}\npubkey_hash: {}\nreminder: run `ng identity export-recovery --out <path>` to back up your root identity",
                    hex_encode(&bundle.pubkey_hash)
                ))
            }
            IdentityCommand::ExportBundle(args) => {
                let client = build_offline_client(ctx, &data_dir);
                let bundle = client.export_member_invite_bundle()?;
                let json = serde_json::to_vec_pretty(&bundle)?;
                write_file_atomic(&args.out, &json)?;
                Ok(format!(
                    "invite bundle exported\nout: {}\npubkey_hash: {}",
                    args.out.display(),
                    hex_encode(&bundle.pubkey_hash())
                ))
            }
            IdentityCommand::ExportRecovery(args) => {
                let passphrase = read_passphrase(ctx.passphrase_provider.as_ref()).await?;
                let client = build_offline_client(ctx, &data_dir);
                let kit_bytes = client.export_recovery_kit(&passphrase)?;
                write_file_atomic_with_mode(&args.out, &kit_bytes, Some(0o600))?;
                Ok(format!(
                    "recovery kit exported\nout: {}\nbytes: {}",
                    args.out.display(),
                    kit_bytes.len()
                ))
            }
        },
        Command::Repo { command } => match command {
            RepoCommand::Init(args) => {
                let sanitize = crate::tty_gate::sanitize_terminal_text;
                let client = build_authenticated_client(global_server, ctx, &data_dir).await?;
                let policy = RepoPolicy {
                    social_history: args.social_history.into(),
                    code_history: args.code_history.into(),
                    strict_human_presence: args.strict,
                };
                let info = client.init_repo(&args.path, &args.name, policy).await?;
                Ok(format!(
                    "repository initialized\nrepo_id: {}\nrepo_name: {}\npath: {}\nepoch: {}\npolicy: {}",
                    info.repo_id,
                    sanitize(&info.repo_name),
                    info.local_path.display(),
                    info.epoch,
                    format_policy(&info.policy)
                ))
            }
            RepoCommand::Policy(args) => {
                let patch = RepoPolicyPatch {
                    social_history: args.social_history.map(Into::into),
                    code_history: args.code_history.map(Into::into),
                    strict_human_presence: args.strict.map(|s| matches!(s, OnOff::On)),
                };
                if patch.is_empty() {
                    let client = build_offline_client(ctx, &data_dir);
                    let current = client.repo_info(&args.path)?;
                    return Ok(format!(
                        "repo_id: {}\nepoch: {}\npolicy: {}",
                        current.repo_id,
                        current.epoch,
                        format_policy(&current.policy)
                    ));
                }

                let offline = build_offline_client(ctx, &data_dir);
                let repo_id = offline.repo_info(&args.path)?.repo_id;
                let client = build_authenticated_client(global_server, ctx, &data_dir).await?;
                let (new_epoch, applied_policy) =
                    client.update_repo_policy_patch(&args.path, patch).await?;
                Ok(format!(
                    "repository policy updated\nrepo_id: {}\nepoch: {new_epoch}\npolicy: {}",
                    repo_id,
                    format_policy(&applied_policy)
                ))
            }
        },
        Command::Invite(args) => {
            let bundle = load_invite_bundle(&args.member_bundle_path)?;
            let offline = build_offline_client(ctx, &data_dir);
            let info = offline.repo_info(&args.path)?;
            if args.grant_social_history && info.policy.social_history != SocialHistoryPolicy::Full
            {
                return Err(CliError::Unsupported(
                    "--grant-social-history requires repository policy `--social-history full` (run `ng repo policy --social-history full` first); `ng-core::NetgroundClient::invite_member` enforces repo-level SocialHistoryPolicy"
                        .into(),
                ));
            }
            let client = build_authenticated_client(global_server, ctx, &data_dir).await?;
            let role: Role = args.role.into();
            let new_epoch = client.invite_member(&args.path, &bundle, role).await?;
            Ok(format!(
                "member invited\nrepo_id: {}\nepoch: {new_epoch}\npubkey_hash: {}\nrole: {}",
                info.repo_id,
                hex_encode(&bundle.pubkey_hash()),
                format_role(role)
            ))
        }
        Command::Verify(args) => {
            let bundle = load_invite_bundle(&args.member_bundle_path)?;
            let client = build_offline_client(ctx, &data_dir);
            let safety_number = client.verify_safety_number(&bundle.user_public)?;
            Ok(format!(
                "safety_number: {safety_number}\npubkey_hash: {}",
                hex_encode(&bundle.pubkey_hash())
            ))
        }
        Command::Clone(args) => {
            let sanitize = crate::tty_gate::sanitize_terminal_text;
            let repo_id = Uuid::parse_str(&args.source).map_err(|_| {
                CliError::InvalidArgument("expected repository UUID or --p2p <ticket>".into())
            })?;
            let client = build_authenticated_client(global_server, ctx, &data_dir).await?;
            let summary = client.clone_repo(repo_id, &args.dir).await?;
            let checked_out_ref = summary
                .checked_out_ref
                .as_deref()
                .map(sanitize)
                .unwrap_or_else(|| "(none)".into());
            let checked_out_commit = summary
                .checked_out_commit
                .as_deref()
                .map(|c| short_oid(&sanitize(c)).to_owned())
                .unwrap_or_else(|| "(none)".into());
            let fingerprint = summary
                .fetch
                .state_root_fingerprint
                .as_deref()
                .map(sanitize)
                .unwrap_or_else(|| "(none)".into());
            Ok(format!(
                "repository cloned\nrepo_id: {}\npath: {}\nepoch: {}\nmanifest_seq: {}\nnew_social_events: {}\nchecked_out_ref: {}\nchecked_out_commit: {}\nstate_root_fingerprint: {}",
                summary.fetch.repo_id,
                args.dir.display(),
                summary.fetch.epoch,
                summary
                    .fetch
                    .manifest_seq
                    .map_or_else(|| "(none)".into(), |s| s.to_string()),
                summary.fetch.new_social_events,
                checked_out_ref,
                checked_out_commit,
                fingerprint,
            ))
        }
        Command::Push(args) => {
            let sanitize = crate::tty_gate::sanitize_terminal_text;
            let client = build_authenticated_client(global_server, ctx, &data_dir).await?;
            let receipt = client.push(&args.path, args.message).await?;
            let mut out = format!(
                "push complete\nrepo_id: {}\nepoch: {}\nmanifest_seq: {}\nuploaded_chunks: {}\nstate_root_fingerprint: {}",
                receipt.repo_id,
                receipt.epoch,
                receipt.manifest_seq,
                receipt.uploaded_chunks,
                sanitize(&receipt.state_root_fingerprint)
            );
            if let Some(ping_seq) = receipt.ping_seq {
                out.push_str(&format!("\nping_seq: {ping_seq}"));
            }
            Ok(out)
        }
        Command::Fetch(args) => {
            let sanitize = crate::tty_gate::sanitize_terminal_text;
            let client = build_authenticated_client(global_server, ctx, &data_dir).await?;
            let summary = client.fetch(&args.path).await?;
            let fingerprint = summary
                .state_root_fingerprint
                .as_deref()
                .map(sanitize)
                .unwrap_or_else(|| "(none)".into());
            Ok(format!(
                "fetch complete\nrepo_id: {}\nepoch: {}\nmanifest_seq: {}\nnew_social_events: {}\nstate_root_fingerprint: {}",
                summary.repo_id,
                summary.epoch,
                summary
                    .manifest_seq
                    .map_or_else(|| "(none)".into(), |s| s.to_string()),
                summary.new_social_events,
                fingerprint
            ))
        }
        Command::Pull(args) => {
            if args.remote_ref.is_some() {
                return Err(CliError::InvalidArgument(
                    "--remote-ref requires a P2P repository".into(),
                ));
            }
            let sanitize = crate::tty_gate::sanitize_terminal_text;
            let client = build_authenticated_client(global_server, ctx, &data_dir).await?;
            let summary = client.pull(&args.path).await?;
            let checked_out_ref = summary
                .checked_out_ref
                .as_deref()
                .map(sanitize)
                .unwrap_or_else(|| "(none)".into());
            let checked_out_commit = summary
                .checked_out_commit
                .as_deref()
                .map(|c| short_oid(&sanitize(c)).to_owned())
                .unwrap_or_else(|| "(none)".into());
            let fingerprint = summary
                .fetch
                .state_root_fingerprint
                .as_deref()
                .map(sanitize)
                .unwrap_or_else(|| "(none)".into());
            Ok(format!(
                "pull complete\nrepo_id: {}\nepoch: {}\nmanifest_seq: {}\nnew_social_events: {}\nchecked_out_ref: {}\nchecked_out_commit: {}\nstate_root_fingerprint: {}",
                summary.fetch.repo_id,
                summary.fetch.epoch,
                summary
                    .fetch
                    .manifest_seq
                    .map_or_else(|| "(none)".into(), |s| s.to_string()),
                summary.fetch.new_social_events,
                checked_out_ref,
                checked_out_commit,
                fingerprint,
            ))
        }
        Command::Ping(args) => {
            let sanitize = crate::tty_gate::sanitize_terminal_text;
            let client = build_authenticated_client(global_server, ctx, &data_dir).await?;
            let seq = client
                .send_ping(&args.path, &args.message, args.commit)
                .await?;
            Ok(format!(
                "ping sent\nseq: {seq}\nmessage: {}",
                sanitize(&args.message)
            ))
        }
        Command::Feed(args) => {
            let client = build_offline_client(ctx, &data_dir);
            let mut items = client.read_feed(&args.path).await?;
            ng_core::chat::project(&mut items);
            let fingerprint = client.state_root_fingerprint(&args.path)?;
            Ok(format_feed_output(
                &items,
                fingerprint.as_deref(),
                Utc::now().timestamp(),
            ))
        }
        Command::Member { command } => match command {
            MemberCommand::Revoke(args) => {
                let target_hash = parse_pubkey_hash_hex(&args.pubkey_hash)?;
                let client = build_authenticated_client(global_server, ctx, &data_dir).await?;
                let new_epoch = client.revoke_member(&args.path, target_hash).await?;
                Ok(format!(
                    "member revoked\nepoch: {new_epoch}\npubkey_hash: {}",
                    hex_encode(&target_hash)
                ))
            }
        },
        Command::Backup { command } => match command {
            BackupCommand::Snapshot(args) => {
                let client = build_authenticated_client(global_server, ctx, &data_dir).await?;
                let record = client
                    .create_server_snapshot(&args.path, &args.label)
                    .await?;
                Ok(format!(
                    "snapshot created\nsnapshot_id: {}\nrepo_id: {}\nmanifest_seq: {}\ncreated_at_unix: {}",
                    record.snapshot_id,
                    record.repo_id,
                    record.manifest_seq,
                    record.created_at_unix
                ))
            }
            BackupCommand::Export(args) => {
                let client = build_authenticated_client(global_server, ctx, &data_dir).await?;
                let summary = client.export_cold_backup(&args.path, &args.out).await?;
                Ok(format!(
                    "cold backup exported\nrepo_id: {}\nepoch: {}\nmanifest_seq: {}\nsocial_events: {}\nchunks: {}\nbytes: {}\nout: {}",
                    summary.repo_id,
                    summary.epoch,
                    summary
                        .manifest_seq
                        .map_or_else(|| "(none)".into(), |s| s.to_string()),
                    summary.social_event_count,
                    summary.chunk_count,
                    summary.archive_bytes,
                    summary.out_file.display()
                ))
            }
            BackupCommand::Restore(args) => {
                let sanitize = crate::tty_gate::sanitize_terminal_text;
                let recovery = args.recovery.ok_or_else(|| {
                    CliError::InvalidArgument("v1 backups require --recovery".into())
                })?;
                let passphrase = read_passphrase(ctx.passphrase_provider.as_ref()).await?;
                let recovery_bytes = std::fs::read(recovery)?;
                let client = build_offline_client(ctx, &data_dir);
                let restored = client
                    .restore_cold_backup_with_gate(
                        &args.file,
                        &recovery_bytes,
                        &passphrase,
                        &args.to,
                    )
                    .await?;
                let checked_out_ref = restored
                    .checked_out_ref
                    .as_deref()
                    .map(sanitize)
                    .unwrap_or_else(|| "(none)".into());
                let checked_out_commit = restored
                    .checked_out_commit
                    .as_deref()
                    .map(|c| short_oid(&sanitize(c)).to_owned())
                    .unwrap_or_else(|| "(none)".into());
                Ok(format!(
                    "cold backup restored\nrepo_id: {}\nrepo_name: {}\nto: {}\nepoch: {}\nmanifest_seq: {}\nchecked_out_ref: {}\nchecked_out_commit: {}\nrestored_feed_items: {}",
                    restored.repo_id,
                    sanitize(&restored.repo_name),
                    args.to.display(),
                    restored.epoch,
                    restored
                        .manifest_seq
                        .map_or_else(|| "(none)".into(), |s| s.to_string()),
                    checked_out_ref,
                    checked_out_commit,
                    restored.restored_feed_items.len()
                ))
            }
        },
        Command::Mcp { command } => match command {
            McpCommand::Serve(args) => {
                let agent_id = normalize_agent_id(&args.agent)?;
                let (raw_server, allow_insecure_http) = match global_server {
                    Some(s) => (s, false),
                    None => load_server_config(&data_dir)?,
                };
                let server_url =
                    normalize_server_url_with_policy(&raw_server, allow_insecure_http)?;
                let root_public = ctx
                    .vault
                    .load_root_public()?
                    .ok_or(CoreError::IdentityNotInitialized)?;
                let device = ctx
                    .vault
                    .load_device_identity()?
                    .ok_or(CoreError::IdentityNotInitialized)?;
                let transport = HttpWsTransport::try_new(&server_url, allow_insecure_http)
                    .map_err(map_url_err)?;
                transport
                    .authenticate(root_public.pubkey_hash(), &device.signing)
                    .await
                    .map_err(CoreError::from)?;

                let policy = Arc::new(McpPolicyStore::new(&data_dir));
                let audit = Arc::new(EncryptedAuditLog::from_device(&data_dir, &device));
                let router = Arc::new(McpRouter::new(
                    transport,
                    Arc::clone(&ctx.vault),
                    &data_dir,
                    policy,
                    audit,
                    Arc::clone(&ctx.approval_gate),
                ));

                match args.transport {
                    McpTransportArg::Stdio => {
                        let stdin = tokio::io::BufReader::new(tokio::io::stdin());
                        let stdout = tokio::io::stdout();
                        serve_stdio(router, agent_id, stdin, stdout).await?;
                        Ok(String::new())
                    }
                    McpTransportArg::Http => {
                        let bind_addr = SocketAddr::from(([127, 0, 0, 1], args.port));
                        let (listener, running) = bind_http_mcp_server(
                            router,
                            HttpMcpConfig {
                                bind_addr,
                                agent_id,
                            },
                        )
                        .await?;
                        {
                            let mut stderr = io::stderr();
                            writeln!(
                                stderr,
                                "netground-mcp listening: http://{}/mcp",
                                running.addr
                            )?;
                            writeln!(stderr, "netground-mcp sse: http://{}/mcp/sse", running.addr)?;
                            writeln!(
                                stderr,
                                "netground-mcp bearer_token: {}",
                                running.bearer_token.as_str()
                            )?;
                            stderr.flush()?;
                        }
                        drop(running.bearer_token);
                        axum::serve(listener, running.router)
                            .with_graceful_shutdown(async {
                                let _ = tokio::signal::ctrl_c().await;
                            })
                            .await?;
                        Ok(String::new())
                    }
                }
            }
            McpCommand::Config(args) => {
                let kind: McpClientKind = args.client.into();
                let ng_bin = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("ng"));
                let generated = generate_client_config(kind, &ng_bin, explicit_data_dir.as_deref());
                match args.out {
                    None => {
                        let mut stderr = io::stderr();
                        let _ =
                            writeln!(stderr, "suggested_path: {}", generated.suggested_path_hint);
                        Ok(generated.snippet)
                    }
                    Some(out_path) => {
                        let target_mode = config_output_mode(&out_path)?;
                        let existing = match std::fs::read_to_string(&out_path) {
                            Ok(prev) => Some(prev),
                            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
                            Err(err) => return Err(err.into()),
                        };
                        let content = match kind {
                            McpClientKind::Claude
                            | McpClientKind::Antigravity
                            | McpClientKind::Generic => merge_json_mcp_config(
                                existing.as_deref(),
                                DEFAULT_MCP_SERVER_NAME,
                                &ng_bin,
                                kind.agent_id(),
                                explicit_data_dir.as_deref(),
                            )?,
                            McpClientKind::Codex => {
                                if let Some(prev) = existing {
                                    if codex_config_has_server_section(
                                        &prev,
                                        DEFAULT_MCP_SERVER_NAME,
                                    ) {
                                        return Err(CliError::InvalidArgument(format!(
                                            "existing Codex config '{}' already defines [mcp_servers.{DEFAULT_MCP_SERVER_NAME}]; refusing to clobber",
                                            out_path.display()
                                        )));
                                    }
                                    let mut combined = prev;
                                    if !combined.is_empty() && !combined.ends_with('\n') {
                                        combined.push('\n');
                                    }
                                    if !combined.is_empty() {
                                        combined.push('\n');
                                    }
                                    combined.push_str(&generated.snippet);
                                    combined
                                } else {
                                    generated.snippet
                                }
                            }
                        };
                        write_file_atomic_with_mode(&out_path, content.as_bytes(), target_mode)?;
                        Ok(format!(
                            "mcp config written\nclient: {}\nformat: {}\nout: {}\nsuggested_path: {}",
                            generated.client,
                            generated.format,
                            out_path.display(),
                            generated.suggested_path_hint
                        ))
                    }
                }
            }
            McpCommand::Policy { command } => {
                let sanitize = crate::tty_gate::sanitize_terminal_text;
                let store = McpPolicyStore::new(&data_dir);
                match command {
                    McpPolicyCommand::Grant(args) => {
                        let repo_id = resolve_repo_id(&args.repo, &data_dir)?;
                        let agent = normalize_agent_id(&args.agent)?;
                        let tier: AgentTier = args.tier.into();
                        store.grant_repo(&agent, repo_id, tier)?;
                        Ok(format!(
                            "mcp policy granted\nagent: {}\nrepo_id: {repo_id}\ntier: {tier}",
                            sanitize(&agent)
                        ))
                    }
                    McpPolicyCommand::Revoke(args) => {
                        let repo_id = resolve_repo_id(&args.repo, &data_dir)?;
                        let agent = normalize_agent_id(&args.agent)?;
                        let removed = store.revoke_repo(&agent, repo_id)?;
                        if removed {
                            Ok(format!(
                                "mcp policy revoked\nagent: {}\nrepo_id: {repo_id}",
                                sanitize(&agent)
                            ))
                        } else {
                            Ok(format!(
                                "mcp policy unchanged (no grant found)\nagent: {}\nrepo_id: {repo_id}",
                                sanitize(&agent)
                            ))
                        }
                    }
                    McpPolicyCommand::List(args) => {
                        let policies = store.list_grants(args.agent.as_deref())?;
                        if policies.is_empty() {
                            return Ok("(no mcp policy grants)".into());
                        }
                        let mut lines = Vec::new();
                        for policy in policies {
                            let safe_agent = sanitize(&policy.agent_id);
                            for grant in policy.grants {
                                lines.push(format!(
                                    "agent: {safe_agent} repo_id: {} tier: {}",
                                    grant.repo_id, grant.tier
                                ));
                            }
                        }
                        Ok(lines.join("\n"))
                    }
                }
            }
            McpCommand::Audit(args) => {
                let sanitize = crate::tty_gate::sanitize_terminal_text;
                let device = ctx
                    .vault
                    .load_device_identity()?
                    .ok_or(CoreError::IdentityNotInitialized)?;
                let log = EncryptedAuditLog::from_device(&data_dir, &device);
                let entries = log.read_all()?;
                let selected = match args.limit {
                    Some(limit) => &entries[entries.len().saturating_sub(limit)..],
                    None => &entries[..],
                };
                if selected.is_empty() {
                    return Ok("(no mcp audit entries)".into());
                }
                let mut lines = Vec::with_capacity(selected.len());
                for entry in selected {
                    let repo_str = entry
                        .repo_id
                        .map_or_else(|| "-".to_owned(), |id| id.to_string());
                    let decision = match entry.decision {
                        AuditDecision::Allowed => "Allowed",
                        AuditDecision::Approved => "Approved",
                        AuditDecision::DeniedByHuman => "DeniedByHuman",
                        AuditDecision::BlockedByPolicy => "BlockedByPolicy",
                        AuditDecision::Failed => "Failed",
                    };
                    lines.push(format!(
                        "#{} ts={} agent={} repo={} tier={} action={} decision={} detail={}",
                        entry.seq,
                        entry.timestamp_unix,
                        sanitize(&entry.agent_id),
                        repo_str,
                        sanitize(&entry.required_tier),
                        sanitize(&entry.action),
                        decision,
                        sanitize(&entry.detail),
                    ));
                }
                Ok(lines.join("\n"))
            }
        },
    }
}

fn map_url_err(err: SyncError) -> CliError {
    match err {
        SyncError::InvalidUrl(msg) => CliError::InvalidServerUrl(msg),
        other => CliError::InvalidServerUrl(other.to_string()),
    }
}

fn build_client(
    server_url: &str,
    allow_insecure_http: bool,
    ctx: &CliContext,
    data_dir: &Path,
) -> Result<NetgroundClient<HttpWsTransport>, CliError> {
    let transport =
        HttpWsTransport::try_new(server_url, allow_insecure_http).map_err(map_url_err)?;
    Ok(NetgroundClient::new(
        transport,
        Arc::clone(&ctx.vault),
        Arc::clone(&ctx.approval_gate),
        data_dir,
    ))
}

fn build_offline_client(ctx: &CliContext, data_dir: &Path) -> NetgroundClient<HttpWsTransport> {
    // `HttpWsTransport::new` does not open any network connection and loopback http:// is allowed.
    let transport = HttpWsTransport::new("http://127.0.0.1:0");
    NetgroundClient::new(
        transport,
        Arc::clone(&ctx.vault),
        Arc::clone(&ctx.approval_gate),
        data_dir,
    )
}

async fn build_authenticated_client(
    server_override: Option<String>,
    ctx: &CliContext,
    data_dir: &Path,
) -> Result<NetgroundClient<HttpWsTransport>, CliError> {
    let (raw_server, allow_insecure_http) = match server_override {
        Some(s) => (s, false),
        None => load_server_config(data_dir)?,
    };
    let server_url = normalize_server_url_with_policy(&raw_server, allow_insecure_http)?;
    let client = build_client(&server_url, allow_insecure_http, ctx, data_dir)?;
    client.authenticate().await?;
    Ok(client)
}

fn config_path(data_dir: &Path) -> PathBuf {
    data_dir.join(CONFIG_FILE_NAME)
}

pub fn normalize_server_url(raw: &str) -> Result<String, CliError> {
    normalize_server_url_with_policy(raw, false)
}

fn normalize_server_url_with_policy(
    raw: &str,
    allow_insecure_http: bool,
) -> Result<String, CliError> {
    validate_server_url(raw, allow_insecure_http).map_err(map_url_err)
}

pub fn save_server_url(data_dir: &Path, server_url: &str) -> Result<(), CliError> {
    save_server_config(data_dir, server_url, false)
}

fn save_server_config(
    data_dir: &Path,
    server_url: &str,
    allow_insecure_http: bool,
) -> Result<(), CliError> {
    let normalized = normalize_server_url_with_policy(server_url, allow_insecure_http)?;
    let persist_allow = allow_insecure_http && validate_server_url(&normalized, false).is_err();
    let payload = if persist_allow {
        serde_json::json!({
            "server_url": normalized,
            "allow_insecure_http": true,
        })
    } else {
        serde_json::json!({ "server_url": normalized })
    };
    let bytes = serde_json::to_vec_pretty(&payload)?;
    write_file_atomic(&config_path(data_dir), &bytes)
}

pub fn load_server_url(data_dir: &Path) -> Result<String, CliError> {
    load_server_config(data_dir).map(|(url, _)| url)
}

fn load_server_config(data_dir: &Path) -> Result<(String, bool), CliError> {
    let path = config_path(data_dir);
    if !path.exists() {
        return Err(CliError::MissingServerUrl);
    }
    let bytes = std::fs::read(&path)?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)?;
    let raw = value
        .get("server_url")
        .and_then(serde_json::Value::as_str)
        .ok_or(CliError::MissingServerUrl)?;
    let allow_insecure_http = value
        .get("allow_insecure_http")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let normalized = normalize_server_url_with_policy(raw, allow_insecure_http)?;
    Ok((normalized, allow_insecure_http))
}

fn load_invite_bundle(path: &Path) -> Result<MemberInviteBundle, CliError> {
    let bytes = std::fs::read(path)?;
    serde_json::from_slice(&bytes).map_err(CliError::from)
}

async fn read_passphrase(
    provider: Option<&PassphraseProvider>,
) -> Result<Zeroizing<String>, CliError> {
    let pass = if let Some(supply) = provider {
        supply()?
    } else if let Ok(p) = std::env::var(RECOVERY_PASSPHRASE_ENV) {
        Zeroizing::new(p)
    } else {
        tokio::task::spawn_blocking(|| -> Result<Zeroizing<String>, CliError> {
            let mut line = if io::stdin().is_terminal() {
                Zeroizing::new(rpassword::prompt_password("Recovery passphrase: ")?)
            } else {
                let mut stderr = io::stderr();
                stderr.write_all(b"Recovery passphrase: ")?;
                stderr.flush()?;
                let mut buf = Zeroizing::new(String::new());
                io::stdin().read_line(&mut buf)?;
                buf
            };
            while line.ends_with(['\r', '\n']) {
                line.pop();
            }
            Ok(line)
        })
        .await
        .map_err(|e| CliError::Io(io::Error::other(format!("passphrase task failed: {e}"))))??
    };
    if pass.is_empty() {
        return Err(CliError::InvalidArgument(
            "recovery passphrase must not be empty".into(),
        ));
    }
    Ok(pass)
}

pub fn parse_pubkey_hash_hex(raw: &str) -> Result<[u8; 32], CliError> {
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(CliError::InvalidArgument(
            "pubkey_hash must be exactly 64 hex characters".into(),
        ));
    }
    let bytes = trimmed.as_bytes();
    let mut out = [0u8; 32];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(bytes[i * 2])?;
        let lo = decode_hex_nibble(bytes[i * 2 + 1])?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_hex_nibble(b: u8) -> Result<u8, CliError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(CliError::InvalidArgument(
            "pubkey_hash contains non-hex character".into(),
        )),
    }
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

fn short_oid(oid: &str) -> &str {
    oid.char_indices()
        .nth(8)
        .map_or(oid, |(idx, _)| &oid[..idx])
}

fn format_policy(policy: &RepoPolicy) -> String {
    let social = match policy.social_history {
        SocialHistoryPolicy::FromJoin => "from-join",
        SocialHistoryPolicy::Full => "full",
    };
    let code = match policy.code_history {
        CodeHistoryPolicy::Full => "full",
        CodeHistoryPolicy::FreshBaseline => "fresh-baseline",
    };
    let strict = if policy.strict_human_presence {
        "on"
    } else {
        "off"
    };
    format!("social_history={social} code_history={code} strict={strict}")
}

fn format_role(role: Role) -> &'static str {
    match role {
        Role::Admin => "admin",
        Role::Member => "member",
        Role::ReadOnly => "read-only",
        Role::Moderator => "moderator",
    }
}

pub fn format_relative_timestamp(event_unix: i64, now_unix: i64) -> String {
    let delta = now_unix.saturating_sub(event_unix);
    if delta < 0 {
        "in future".into()
    } else if delta < 60 {
        format!("{delta}s ago")
    } else if delta < 3600 {
        format!("{}m ago", delta / 60)
    } else if delta < 86_400 {
        format!("{}h ago", delta / 3600)
    } else {
        format!("{}d ago", delta / 86_400)
    }
}

pub fn format_feed_output(
    items: &[DecryptedFeedItem],
    state_root_fingerprint: Option<&str>,
    now_unix: i64,
) -> String {
    let sanitize = crate::tty_gate::sanitize_terminal_text;
    let mut lines = Vec::new();
    let fp = state_root_fingerprint
        .map(sanitize)
        .unwrap_or_else(|| "(none)".into());
    lines.push(format!("state_root_fingerprint: {fp}"));
    if items.is_empty() {
        lines.push("(no feed items)".into());
        return lines.join("\n");
    }

    let visibility = ng_core::chat_visibility(items);
    for item in items {
        let rel = format_relative_timestamp(item.payload.created_at_unix, now_unix);
        let author = if item.payload.author_display_hint.is_empty() {
            hex_encode(&item.author_pubkey_hash[..8])
        } else {
            sanitize(&item.payload.author_display_hint)
        };
        match &item.payload.kind {
            SocialEventKind::CommitPing {
                message,
                commit_oid,
                mentions,
                ..
            } => {
                let message = sanitize(message);
                let safe_oid = sanitize(commit_oid);
                let mention_suffix = if mentions.is_empty() {
                    String::new()
                } else {
                    let safe_mentions: Vec<String> = mentions.iter().map(|m| sanitize(m)).collect();
                    format!(" [mentions: {}]", safe_mentions.join(", "))
                };
                lines.push(format!(
                    "#{} [e{}] {} ({}) commit {} — {}{}",
                    item.seq,
                    item.epoch,
                    author,
                    rel,
                    short_oid(&safe_oid),
                    message,
                    mention_suffix
                ));
            }
            SocialEventKind::ChatNote { message, mentions } => {
                if visibility
                    .get(&item.event_hash)
                    .is_some_and(|change| change.hidden)
                {
                    lines.push(format!(
                        "#{} [e{}] {} ({}) note — [message hidden]",
                        item.seq, item.epoch, author, rel
                    ));
                    continue;
                }
                let message = sanitize(message);
                let mention_suffix = if mentions.is_empty() {
                    String::new()
                } else {
                    let safe_mentions: Vec<String> = mentions.iter().map(|m| sanitize(m)).collect();
                    format!(" [mentions: {}]", safe_mentions.join(", "))
                };
                lines.push(format!(
                    "#{} [e{}] {} ({}) note — {}{}",
                    item.seq, item.epoch, author, rel, message, mention_suffix
                ));
            }
            SocialEventKind::ChatVisibility { .. }
            | SocialEventKind::TaskLabels { .. }
            | SocialEventKind::ChatChannels { .. }
            | SocialEventKind::InviteLifecycle { .. }
            | SocialEventKind::PrivateChannelEpoch { .. }
            | SocialEventKind::PrivateChannelMessage { .. }
            | SocialEventKind::PrivateChannelCarry { .. }
            | SocialEventKind::AttachmentMessage { .. }
            | SocialEventKind::PrivateChannelAttachment { .. }
            | SocialEventKind::ProfileAvatar { .. } => {}
            SocialEventKind::ReviewComment {
                commit_oid,
                file_path,
                start_line,
                end_line,
                body,
                status,
            } => {
                let safe_oid = sanitize(commit_oid);
                let file_path = sanitize(file_path);
                let body = sanitize(body);
                lines.push(format!(
                    "#{} [e{}] {} ({}) review {:?} {} {}:{}–{} — {}",
                    item.seq,
                    item.epoch,
                    author,
                    rel,
                    status,
                    short_oid(&safe_oid),
                    file_path,
                    start_line,
                    end_line,
                    body
                ));
            }
        }
    }

    lines.join("\n")
}

fn resolve_repo_id(raw: &str, data_dir: &Path) -> Result<Uuid, CliError> {
    let trimmed = raw.trim();
    if let Ok(id) = Uuid::parse_str(trimmed) {
        return Ok(id);
    }
    let target_path = Path::new(trimmed);
    let canonical_target =
        std::fs::canonicalize(target_path).unwrap_or_else(|_| target_path.to_path_buf());
    let store = LocalStore::new(data_dir);
    for entry in store.list_repos()? {
        let canonical_entry =
            std::fs::canonicalize(&entry.local_path).unwrap_or_else(|_| entry.local_path.clone());
        if canonical_entry == canonical_target {
            return Ok(entry.repo_id);
        }
    }
    Err(CliError::InvalidArgument(format!(
        "repository '{trimmed}' is neither a valid UUID nor a tracked repository path in {}",
        data_dir.display()
    )))
}

fn config_output_mode(path: &Path) -> Result<Option<u32>, io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        match std::fs::metadata(path) {
            Ok(meta) => Ok(Some(meta.permissions().mode() & 0o777)),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Some(0o600)),
            Err(err) => Err(err),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(None)
    }
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_basic = false;
    let mut in_literal = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_basic {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_basic = false;
            }
            continue;
        }
        if in_literal {
            if ch == '\'' {
                in_literal = false;
            }
            continue;
        }
        match ch {
            '"' => in_basic = true,
            '\'' => in_literal = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_toml_key_path(mut input: &str) -> Option<(Vec<String>, &str)> {
    let mut segments = Vec::new();
    loop {
        input = input.trim_start_matches([' ', '\t']);
        let (segment, rest) = if let Some(after_open) = input.strip_prefix('"') {
            let mut key = String::new();
            let mut chars = after_open.char_indices();
            let mut end_idx = None;
            while let Some((idx, ch)) = chars.next() {
                match ch {
                    '\\' => {
                        let (_, esc) = chars.next()?;
                        let unescaped = match esc {
                            '\\' => '\\',
                            '"' => '"',
                            'b' => '\u{0008}',
                            't' => '\t',
                            'n' => '\n',
                            'f' => '\u{000c}',
                            'r' => '\r',
                            'u' => {
                                let mut hex = String::with_capacity(4);
                                for _ in 0..4 {
                                    hex.push(chars.next()?.1);
                                }
                                char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?
                            }
                            'U' => {
                                let mut hex = String::with_capacity(8);
                                for _ in 0..8 {
                                    hex.push(chars.next()?.1);
                                }
                                char::from_u32(u32::from_str_radix(&hex, 16).ok()?)?
                            }
                            _ => return None,
                        };
                        key.push(unescaped);
                    }
                    '"' => {
                        end_idx = Some(idx + 1);
                        break;
                    }
                    c if c.is_control() => return None,
                    c => key.push(c),
                }
            }
            let end = end_idx?;
            (key, &after_open[end..])
        } else if let Some(after_open) = input.strip_prefix('\'') {
            let end = after_open.find('\'')?;
            let key = &after_open[..end];
            if key.chars().any(char::is_control) {
                return None;
            }
            (key.to_owned(), &after_open[end + 1..])
        } else {
            let len = input
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
                .count();
            if len == 0 {
                return None;
            }
            (input[..len].to_owned(), &input[len..])
        };

        segments.push(segment);
        let rest = rest.trim_start_matches([' ', '\t']);
        if let Some(after_dot) = rest.strip_prefix('.') {
            input = after_dot;
        } else {
            return Some((segments, rest));
        }
    }
}

fn codex_config_has_server_section(existing: &str, server_name: &str) -> bool {
    let content = existing.strip_prefix('\u{feff}').unwrap_or(existing);
    let mut current_table: Vec<String> = Vec::new();

    for raw_line in content.lines() {
        let code = strip_toml_comment(raw_line).trim();
        if code.is_empty() {
            continue;
        }

        if let Some(after_open) = code.strip_prefix("[[") {
            if let Some((segments, rest)) = parse_toml_key_path(after_open) {
                if rest
                    .trim_start_matches([' ', '\t'])
                    .strip_prefix("]]")
                    .is_some_and(|tail| tail.trim().is_empty())
                {
                    if segments.len() == 1 && segments[0] == "mcp_servers"
                        || segments.len() >= 2
                            && segments[0] == "mcp_servers"
                            && segments[1] == server_name
                    {
                        return true;
                    }
                    current_table = segments;
                    continue;
                }
            }
            continue;
        }

        if let Some(after_open) = code.strip_prefix('[') {
            if let Some((segments, rest)) = parse_toml_key_path(after_open) {
                if rest
                    .trim_start_matches([' ', '\t'])
                    .strip_prefix(']')
                    .is_some_and(|tail| tail.trim().is_empty())
                {
                    if segments.len() >= 2
                        && segments[0] == "mcp_servers"
                        && segments[1] == server_name
                    {
                        return true;
                    }
                    current_table = segments;
                    continue;
                }
            }
            continue;
        }

        if let Some((key_segments, rest)) = parse_toml_key_path(code) {
            if rest.trim_start_matches([' ', '\t']).starts_with('=') {
                let mut full_key = current_table.clone();
                full_key.extend(key_segments);
                if full_key.len() == 1 && full_key[0] == "mcp_servers" {
                    return true;
                }
                if full_key.len() >= 2 && full_key[0] == "mcp_servers" && full_key[1] == server_name
                {
                    return true;
                }
            }
        }
    }

    false
}

fn write_file_atomic(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    write_file_atomic_with_mode(path, bytes, None)
}

fn write_file_atomic_with_mode(
    path: &Path,
    bytes: &[u8],
    unix_mode: Option<u32>,
) -> Result<(), CliError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ng-file");
    let tmp_path = parent.join(format!(".{file_name}.{}.tmp", Uuid::new_v4()));

    let res = (|| -> Result<(), CliError> {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        #[cfg(not(unix))]
        let _ = unix_mode;
        let mut file = opts.open(&tmp_path)?;
        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        file.write_all(bytes)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    res
}

#[cfg(test)]
mod tests {
    use ng_social::{ReviewStatus, SocialEventPayload};
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn parses_all_cli_subcommands() {
        let repo_id = Uuid::new_v4().to_string();
        let hash = "ab".repeat(32);
        let cases: Vec<Vec<&str>> = vec![
            vec![
                "ng",
                "identity",
                "init",
                "--server",
                "http://127.0.0.1:8080",
                "--invite-code",
                "INV",
            ],
            vec!["ng", "identity", "export-bundle", "--out", "me.json"],
            vec!["ng", "identity", "export-recovery", "--out", "me.ngkit"],
            vec![
                "ng",
                "repo",
                "init",
                "MyRepo",
                "--social-history",
                "full",
                "--code-history",
                "fresh-baseline",
                "--strict",
            ],
            vec![
                "ng",
                "repo",
                "policy",
                "--social-history",
                "from-join",
                "--code-history",
                "full",
                "--strict",
                "off",
            ],
            vec![
                "ng",
                "invite",
                "bob.json",
                "--role",
                "read-only",
                "--grant-social-history",
            ],
            vec!["ng", "verify", "bob.json"],
            vec!["ng", "clone", &repo_id, "dest"],
            vec!["ng", "push", "-m", "knk güncelledim haberin olsun"],
            vec!["ng", "fetch"],
            vec!["ng", "pull"],
            vec!["ng", "ping", "selam", "--commit", "0123456789abcdef"],
            vec!["ng", "feed"],
            vec!["ng", "member", "revoke", &hash],
            vec!["ng", "backup", "snapshot", "--label", "v1"],
            vec!["ng", "backup", "export", "--out", "repo.ngbak"],
            vec![
                "ng",
                "backup",
                "restore",
                "repo.ngbak",
                "--recovery",
                "me.ngkit",
                "--to",
                "out_dir",
            ],
            vec!["ng", "mcp", "serve"],
            vec![
                "ng",
                "mcp",
                "serve",
                "--transport",
                "http",
                "--port",
                "4242",
                "--agent",
                "claude",
            ],
            vec!["ng", "mcp", "config", "--client", "claude"],
            vec![
                "ng",
                "mcp",
                "config",
                "--client",
                "codex",
                "--out",
                "config.toml",
            ],
            vec!["ng", "mcp", "config", "--client", "antigravity"],
            vec!["ng", "mcp", "config", "--client", "generic"],
            vec![
                "ng",
                "mcp",
                "policy",
                "grant",
                "--agent",
                "claude",
                "--repo",
                &repo_id,
                "--tier",
                "write-guarded",
            ],
            vec![
                "ng", "mcp", "policy", "revoke", "--agent", "claude", "--repo", &repo_id,
            ],
            vec!["ng", "mcp", "policy", "list", "--agent", "claude"],
            vec!["ng", "mcp", "audit", "--limit", "10"],
        ];
        for args in cases {
            assert!(
                Cli::try_parse_from(&args).is_ok(),
                "failed to parse {args:?}"
            );
        }

        // `admin` tier is never grantable via CLI.
        assert!(Cli::try_parse_from([
            "ng", "mcp", "policy", "grant", "--agent", "claude", "--repo", &repo_id, "--tier",
            "admin",
        ])
        .is_err());
    }

    #[test]
    fn detects_existing_codex_netground_section_variants() {
        for existing in [
            "[mcp_servers.netground]\ncommand = \"ng\"\n",
            "  [mcp_servers.netground] # comment\n",
            "\u{feff}[mcp_servers.netground]\ncommand = \"ng\"\n",
            "\u{feff}mcp_servers = { other = { command = \"npx\" } }\n",
            "[mcp_servers.netground.env]\nFOO = \"1\"\n",
            "[mcp_servers.\"netground\"]\ncommand = \"ng\"\n",
            "[mcp_servers.'netground']\ncommand = \"ng\"\n",
            "[ mcp_servers.netground ]\ncommand = \"ng\"\n",
            "[mcp_servers . netground]\ncommand = \"ng\"\n",
            "[[mcp_servers.netground]]\ncommand = \"ng\"\n",
            "[[mcp_servers]]\ncommand = \"ng\"\n",
            "[\"mcp_servers\".\"netground\"]\ncommand = \"ng\"\n",
            "mcp_servers = { other = { command = \"npx\" } }\n",
            "\"mcp_servers\" = { other = { command = \"npx\" } }\n",
            "'mcp_servers' = { other = { command = \"npx\" } }\n",
            "mcp_servers.netground = { command = \"ng\" }\n",
            "mcp_servers.\"netground\" = { command = \"ng\" }\n",
            "mcp_servers.'netground' = { command = \"ng\" }\n",
            "\"mcp_servers\".netground = { command = \"ng\" }\n",
            "mcp_servers . netground = { command = \"ng\" }\n",
            "mcp_servers . \"netground\" . command = \"ng\"\n",
            "[mcp_servers]\nnetground = { command = \"ng\" }\n",
            "[mcp_servers]\n\"netground\".command = \"ng\"\n",
            "[mcp_servers]\n'netground' = { command = \"ng\" }\n",
        ] {
            assert!(
                codex_config_has_server_section(existing, "netground"),
                "expected collision detection for:\n{existing}"
            );
        }
        for safe in [
            "",
            "\u{feff}model = \"gpt-5\"\n",
            "model = \"gpt-5\"\n",
            "[mcp_servers.other]\ncommand = \"npx\"\n",
            "[mcp_servers.other]\ncommand = \"echo # [mcp_servers.netground]\"\n",
            "# [mcp_servers.netground]\n",
            "[mcp_servers.netground-dev]\ncommand = \"ng\"\n",
            "[other]\nnetground = true\n",
            "[other]\nmcp_servers = {}\n",
        ] {
            assert!(
                !codex_config_has_server_section(safe, "netground"),
                "unexpected collision detection for:\n{safe}"
            );
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn mcp_config_out_defaults_to_0600_and_preserves_existing_mode() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = TempDir::new().unwrap();
        let ctx = CliContext {
            default_data_dir: tmp.path().join("data"),
            vault: Arc::new(ng_core::MemoryVault::new()),
            approval_gate: Arc::new(ng_core::DenyAllGate),
            passphrase_provider: None,
        };

        let new_cfg = tmp.path().join("new-claude.json");
        let cli = Cli::try_parse_from([
            "ng",
            "mcp",
            "config",
            "--client",
            "claude",
            "--out",
            new_cfg.to_str().unwrap(),
        ])
        .unwrap();
        execute_cli(cli, &ctx).await.unwrap();
        assert_eq!(
            std::fs::metadata(&new_cfg).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let existing_cfg = tmp.path().join("existing-claude.json");
        std::fs::write(&existing_cfg, r#"{"theme":"dark"}"#).unwrap();
        std::fs::set_permissions(&existing_cfg, std::fs::Permissions::from_mode(0o640)).unwrap();
        let cli = Cli::try_parse_from([
            "ng",
            "mcp",
            "config",
            "--client",
            "claude",
            "--out",
            existing_cfg.to_str().unwrap(),
        ])
        .unwrap();
        execute_cli(cli, &ctx).await.unwrap();
        assert_eq!(
            std::fs::metadata(&existing_cfg)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );
    }

    #[test]
    fn config_server_url_roundtrip_and_validation() {
        let tmp = TempDir::new().unwrap();
        assert!(matches!(
            load_server_url(tmp.path()),
            Err(CliError::MissingServerUrl)
        ));
        assert!(save_server_url(tmp.path(), "ftp://bad.example").is_err());
        assert!(save_server_url(tmp.path(), "https://").is_err());
        assert!(save_server_url(tmp.path(), "http://example.com:8443").is_err());
        assert!(save_server_url(tmp.path(), "http://192.168.1.50:8443").is_err());
        assert!(save_server_url(tmp.path(), "http://127.0.0.1.evil.com:8443").is_err());
        assert!(save_server_url(tmp.path(), "http://localhost@evil.com:8443").is_err());

        save_server_url(tmp.path(), "http://127.0.0.1:9000/").unwrap();
        assert_eq!(
            load_server_url(tmp.path()).unwrap(),
            "http://127.0.0.1:9000"
        );
        let default_cfg: serde_json::Value =
            serde_json::from_slice(&std::fs::read(config_path(tmp.path())).unwrap()).unwrap();
        assert!(default_cfg.get("allow_insecure_http").is_none());

        save_server_config(tmp.path(), "http://192.168.1.50:8443/", true).unwrap();
        assert_eq!(
            load_server_url(tmp.path()).unwrap(),
            "http://192.168.1.50:8443"
        );
        let opt_in_cfg: serde_json::Value =
            serde_json::from_slice(&std::fs::read(config_path(tmp.path())).unwrap()).unwrap();
        assert_eq!(opt_in_cfg["allow_insecure_http"], true);

        // Remote http:// in config.json without boolean `allow_insecure_http: true` fails closed.
        std::fs::write(
            config_path(tmp.path()),
            r#"{"server_url":"http://192.168.1.50:8443"}"#,
        )
        .unwrap();
        assert!(matches!(
            load_server_url(tmp.path()),
            Err(CliError::InvalidServerUrl(_))
        ));
        std::fs::write(
            config_path(tmp.path()),
            r#"{"server_url":"http://192.168.1.50:8443","allow_insecure_http":"true"}"#,
        )
        .unwrap();
        assert!(matches!(
            load_server_url(tmp.path()),
            Err(CliError::InvalidServerUrl(_))
        ));
    }

    #[test]
    fn save_server_config_omits_allow_insecure_http_when_not_required() {
        let tmp = TempDir::new().unwrap();

        // Even if allow_insecure_http is true, https:// and loopback http:// never persist it.
        save_server_config(tmp.path(), "https://sync.team.dev/", true).unwrap();
        let https_cfg: serde_json::Value =
            serde_json::from_slice(&std::fs::read(config_path(tmp.path())).unwrap()).unwrap();
        assert_eq!(https_cfg["server_url"], "https://sync.team.dev");
        assert!(
            https_cfg.get("allow_insecure_http").is_none(),
            "https:// must not persist allow_insecure_http: {https_cfg}"
        );

        save_server_config(tmp.path(), "http://127.0.0.1:8443/", true).unwrap();
        let loopback_cfg: serde_json::Value =
            serde_json::from_slice(&std::fs::read(config_path(tmp.path())).unwrap()).unwrap();
        assert_eq!(loopback_cfg["server_url"], "http://127.0.0.1:8443");
        assert!(
            loopback_cfg.get("allow_insecure_http").is_none(),
            "loopback http:// must not persist allow_insecure_http: {loopback_cfg}"
        );

        // Switching from an opted-in remote http:// URL to https:// clears allow_insecure_http.
        save_server_config(tmp.path(), "http://192.168.1.50:8443/", true).unwrap();
        let remote_cfg: serde_json::Value =
            serde_json::from_slice(&std::fs::read(config_path(tmp.path())).unwrap()).unwrap();
        assert_eq!(remote_cfg["allow_insecure_http"], true);

        save_server_config(tmp.path(), "https://sync.team.dev/", false).unwrap();
        let cleared_cfg: serde_json::Value =
            serde_json::from_slice(&std::fs::read(config_path(tmp.path())).unwrap()).unwrap();
        assert_eq!(cleared_cfg["server_url"], "https://sync.team.dev");
        assert!(
            cleared_cfg.get("allow_insecure_http").is_none(),
            "switching to https:// must clear allow_insecure_http: {cleared_cfg}"
        );
    }

    #[tokio::test]
    async fn identity_init_allow_insecure_http_flag_gates_remote_http() {
        let parsed = Cli::try_parse_from([
            "ng",
            "identity",
            "init",
            "--server",
            "http://192.168.1.50:8443",
            "--allow-insecure-http",
        ])
        .expect("expected --allow-insecure-http flag to parse");
        match parsed.command {
            Command::Identity {
                command: IdentityCommand::Init(args),
            } => assert!(args.allow_insecure_http),
            other => panic!("unexpected command: {other:?}"),
        }

        let tmp = TempDir::new().unwrap();
        let data_dir = tmp.path().join("data");
        let ctx = CliContext {
            default_data_dir: data_dir.clone(),
            vault: Arc::new(ng_core::MemoryVault::new()),
            approval_gate: Arc::new(ng_core::DenyAllGate),
            passphrase_provider: None,
        };

        let rejected = Cli::try_parse_from([
            "ng",
            "identity",
            "init",
            "--server",
            "http://192.168.1.50:8443",
        ])
        .unwrap();
        let err = execute_cli(rejected, &ctx).await.unwrap_err();
        assert!(
            matches!(err, CliError::InvalidServerUrl(ref msg) if msg.contains("https://")),
            "expected InvalidServerUrl requiring https://, got {err:?}"
        );
        assert!(!config_path(&data_dir).exists());
    }

    #[test]
    fn parses_pubkey_hash_hex_strictly() {
        let hex = "0a".repeat(32);
        let parsed = parse_pubkey_hash_hex(&hex).unwrap();
        assert_eq!(parsed, [0x0a; 32]);
        assert_eq!(parse_pubkey_hash_hex(&"0A".repeat(32)).unwrap(), [0x0a; 32]);
        assert!(parse_pubkey_hash_hex("0a").is_err());
        assert!(parse_pubkey_hash_hex(&"zz".repeat(32)).is_err());
    }

    #[test]
    fn formats_relative_timestamps_and_feed_variants() {
        assert_eq!(format_relative_timestamp(100, 105), "5s ago");
        assert_eq!(format_relative_timestamp(100, 220), "2m ago");
        assert_eq!(format_relative_timestamp(100, 7300), "2h ago");
        assert_eq!(format_relative_timestamp(100, 172_900), "2d ago");
        assert_eq!(format_relative_timestamp(200, 100), "in future");

        let empty = format_feed_output(&[], None, 1000);
        assert!(empty.contains("state_root_fingerprint: (none)"));
        assert!(empty.contains("(no feed items)"));

        let items = vec![
            DecryptedFeedItem {
                seq: 1,
                epoch: 0,
                event_hash: [1; 32],
                author_pubkey_hash: [2; 32],
                payload: SocialEventPayload {
                    author_display_hint: "alice123".into(),
                    created_at_unix: 995,
                    kind: SocialEventKind::CommitPing {
                        message: "knk güncelledim".into(),
                        commit_oid: "abcdef0123456789".into(),
                        changed_files_count: 1,
                        mentions: vec!["@bob".into()],
                    },
                },
            },
            DecryptedFeedItem {
                seq: 2,
                epoch: 0,
                event_hash: [3; 32],
                author_pubkey_hash: [4; 32],
                payload: SocialEventPayload {
                    author_display_hint: String::new(),
                    created_at_unix: 880,
                    kind: SocialEventKind::ChatNote {
                        message: "eyw knk".into(),
                        mentions: vec![],
                    },
                },
            },
            DecryptedFeedItem {
                seq: 3,
                epoch: 1,
                event_hash: [5; 32],
                author_pubkey_hash: [6; 32],
                payload: SocialEventPayload {
                    author_display_hint: "bob456".into(),
                    created_at_unix: 1000,
                    kind: SocialEventKind::ReviewComment {
                        commit_oid: "1122334455667788".into(),
                        file_path: "src/lib.rs".into(),
                        start_line: 10,
                        end_line: 12,
                        body: "lgtm".into(),
                        status: ReviewStatus::Lgtm,
                    },
                },
            },
        ];

        let rendered = format_feed_output(&items, Some("deadbeefcafebabe"), 1000);
        assert!(rendered.contains("state_root_fingerprint: deadbeefcafebabe"));
        assert!(rendered.contains("commit abcdef01 — knk güncelledim [mentions: @bob]"));
        assert!(rendered.contains("note — eyw knk"));
        assert!(rendered.contains("review Lgtm 11223344 src/lib.rs:10–12 — lgtm"));
    }

    #[test]
    fn rejects_passphrase_cli_flag() {
        assert!(Cli::try_parse_from([
            "ng",
            "identity",
            "export-recovery",
            "--out",
            "me.ngkit",
            "--passphrase",
            "pw",
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "ng",
            "backup",
            "restore",
            "repo.ngbak",
            "--recovery",
            "me.ngkit",
            "--to",
            "out_dir",
            "--passphrase",
            "pw",
        ])
        .is_err());
    }

    #[test]
    fn short_oid_handles_multibyte_utf8_safely() {
        assert_eq!(short_oid("ééééééééé"), "éééééééé");
        assert_eq!(short_oid("abcdef"), "abcdef");
        assert_eq!(short_oid("0123456789abcdef"), "01234567");
    }

    #[test]
    fn feed_output_sanitizes_ansi_and_control_characters() {
        let items = vec![
            DecryptedFeedItem {
                seq: 1,
                epoch: 0,
                event_hash: [1; 32],
                author_pubkey_hash: [2; 32],
                payload: SocialEventPayload {
                    author_display_hint: "\x1b[2J\rFAKE".into(),
                    created_at_unix: 995,
                    kind: SocialEventKind::CommitPing {
                        message: "ok\x1b]0;spoof\x07\nNEXT".into(),
                        commit_oid: "\x1b[31mééééééééé".into(),
                        changed_files_count: 1,
                        mentions: vec!["@bob\x1b[0m\r!".into()],
                    },
                },
            },
            DecryptedFeedItem {
                seq: 2,
                epoch: 0,
                event_hash: [3; 32],
                author_pubkey_hash: [4; 32],
                payload: SocialEventPayload {
                    author_display_hint: "alice".into(),
                    created_at_unix: 998,
                    kind: SocialEventKind::ReviewComment {
                        commit_oid: "1122334455667788".into(),
                        file_path: "src/\rlib.rs".into(),
                        start_line: 1,
                        end_line: 2,
                        body: "bad\x1b[2J\nline".into(),
                        status: ReviewStatus::CommentOnly,
                    },
                },
            },
        ];

        let rendered = format_feed_output(&items, Some("deadbeefcafebabe"), 1000);
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\r'));
        assert!(!rendered.contains('\x07'));
        assert!(!rendered.contains("[2J"));
        assert!(!rendered.contains("spoof"));
        assert_eq!(rendered.lines().count(), 3);
        assert!(rendered.contains("commit éééééééé"));
        assert!(rendered.contains("FAKE"));
        assert!(rendered.contains("NEXT"));
    }

    #[tokio::test]
    async fn read_passphrase_uses_provider_and_rejects_empty() {
        let empty: PassphraseProvider = Arc::new(|| Ok(Zeroizing::new(String::new())));
        assert!(read_passphrase(Some(&empty)).await.is_err());

        let valid: PassphraseProvider = Arc::new(|| Ok(Zeroizing::new("secret".into())));
        assert_eq!(
            read_passphrase(Some(&valid)).await.unwrap().as_str(),
            "secret"
        );
    }

    #[cfg(unix)]
    #[test]
    fn write_file_atomic_with_mode_sets_0600() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = TempDir::new().unwrap();
        let out = tmp.path().join("recovery.ngkit");
        write_file_atomic_with_mode(&out, b"secret-kit", Some(0o600)).unwrap();
        let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
}
