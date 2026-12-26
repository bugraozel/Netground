//! Blind storage daemon. This crate never opens a user vault or unwraps epoch keys.
use clap::{Parser, ValueEnum};
use ng_p2p::{P2pError, P2pNode, P2pNodeConfig, P2pRepoStore, P2pResult, PinningPolicy};
use std::{collections::HashMap, path::PathBuf};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, ValueEnum)]
pub enum Policy {
    Allowlist,
    Open,
}

#[derive(Debug, Parser)]
#[command(
    name = "ng-seed",
    version,
    about = "Store and relay signed, encrypted Netground journals"
)]
pub struct SeedArgs {
    #[arg(long)]
    pub data_dir: PathBuf,
    #[arg(long, value_enum, default_value = "allowlist")]
    pub policy: Policy,
    /// Repeat to allow more repositories. An optional genesis hash pins the owner.
    #[arg(long, value_name = "UUID[:EPOCH0_HASH]")]
    pub allow_repo: Vec<String>,
    #[arg(long, default_value_t = 64)]
    pub max_repos: u64,
    /// Per-repository limit in MiB of signed records.
    #[arg(long, default_value_t = 256)]
    pub max_repo_mb: u64,
    /// Aggregate limit in MiB.
    #[arg(long, default_value_t = 2048)]
    pub max_total_mb: u64,
    /// UDP port (0 selects an available port).
    #[arg(long, default_value_t = 0)]
    pub bind_port: u16,
    #[arg(long, default_value = "Netground Seed")]
    pub label: String,
    /// Direct UDP only, without external relay services.
    #[arg(long)]
    pub no_relay: bool,
}
fn bad(s: &str) -> P2pError {
    P2pError::Invalid(s.into())
}
impl SeedArgs {
    fn policies(&self) -> P2pResult<(PinningPolicy, Option<PinningPolicy>)> {
        if self.label.chars().any(char::is_control) || self.label.len() > 128 {
            return Err(bad("invalid seed label"));
        }
        let bytes = |n: u64| n.checked_mul(1 << 20).ok_or_else(|| bad("quota overflow"));
        let limits = PinningPolicy::OpenWithQuota {
            max_repos: self.max_repos,
            max_repo_bytes: bytes(self.max_repo_mb)?,
            max_total_bytes: bytes(self.max_total_mb)?,
        };
        match self.policy {
            Policy::Open => {
                if !self.allow_repo.is_empty() {
                    return Err(bad("--policy open cannot include --allow-repo"));
                }
                Ok((limits, None))
            }
            Policy::Allowlist => {
                let mut pins = HashMap::new();
                for raw in &self.allow_repo {
                    let (id, pin) = match raw.split_once(':') {
                        Some((id, h)) => (
                            id,
                            Some(
                                *blake3::Hash::from_hex(h)
                                    .map_err(|_| bad("invalid epoch0 hash"))?
                                    .as_bytes(),
                            ),
                        ),
                        None => (raw.as_str(), None),
                    };
                    let id = Uuid::parse_str(id).map_err(|_| bad("invalid repository UUID"))?;
                    if pins.insert(id, pin).is_some() {
                        return Err(bad("duplicate repository UUID"));
                    }
                }
                Ok((PinningPolicy::Allowlist(pins), Some(limits)))
            }
        }
    }
    pub async fn start(&self) -> P2pResult<P2pNode> {
        self.bind(false).await
    }
    pub async fn start_loopback(&self) -> P2pResult<P2pNode> {
        self.bind(true).await
    }
    async fn bind(&self, local: bool) -> P2pResult<P2pNode> {
        let (gate, limits) = self.policies()?;
        let mut store = P2pRepoStore::open(&self.data_dir, gate).await?;
        if let Some(limits) = limits {
            store = store.with_additional_policy(limits)
        }
        let mut config = P2pNodeConfig::persistent(&self.data_dir)?;
        config.loopback_only = local;
        P2pNode::start_bound(config, store, self.bind_port, self.no_relay).await
    }
}
