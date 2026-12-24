use std::net::SocketAddr;
use std::path::PathBuf;

use clap::Parser;
use ng_server::{build_router, ServerConfig, SERVER_VERSION};
use tokio::net::TcpListener;

#[derive(Debug, Parser)]
#[command(
    name = "netground-server",
    version = SERVER_VERSION,
    about = "Zero-Knowledge relay and encrypted blob storage server for Netground"
)]
struct Cli {
    /// TCP socket address to bind.
    #[arg(long, default_value = "127.0.0.1:8443")]
    bind: SocketAddr,

    /// SQLite database URL (created automatically if missing).
    #[arg(long, default_value = "sqlite://netground-server.db?mode=rwc")]
    db: String,

    /// Directory holding content-addressed encrypted blob chunks.
    #[arg(long, default_value = "./netground-blobs")]
    blob_dir: PathBuf,

    /// Optional invite code required for POST /v1/auth/register (falls back to NG_SERVER_INVITE_CODE).
    #[arg(long)]
    invite_code: Option<String>,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let registration_invite_code = cli.invite_code.or_else(|| {
        std::env::var("NG_SERVER_INVITE_CODE")
            .ok()
            .filter(|s| !s.is_empty())
    });

    let config = ServerConfig {
        bind_addr: cli.bind,
        db_url: cli.db,
        blob_dir: cli.blob_dir,
        registration_invite_code,
    };

    let router = build_router(config.clone()).await?;
    let listener = TcpListener::bind(config.bind_addr).await?;
    eprintln!(
        "netground-server v{} listening on {}",
        SERVER_VERSION,
        listener.local_addr()?
    );
    axum::serve(listener, router)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
