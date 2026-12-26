use thiserror::Error;

pub type P2pResult<T> = Result<T, P2pError>;

#[derive(Debug, Error)]
pub enum P2pError {
    #[error("invalid P2P message: {0}")]
    Invalid(String),
    #[error("stale request, latest epoch is {latest_epoch}")]
    StaleEpoch { latest_epoch: u64 },
    #[error("stream quarantined")]
    Quarantined,
    #[error("conflicting signed records")]
    Equivocation,
    #[error("pin quota exceeded")]
    Quota,
    #[error("operation denied by policy or membership")]
    Denied,
    #[error("record not found")]
    NotFound,
    #[error("peer transport: {0}")]
    Network(String),
    #[error(transparent)]
    Sql(#[from] sqlx::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Codec(#[from] postcard::Error),
    #[error(transparent)]
    Core(#[from] ng_core::CoreError),
    #[error(transparent)]
    Vcs(#[from] ng_vcs::VcsError),
    #[error(transparent)]
    Social(#[from] ng_social::SocialError),
    #[error(transparent)]
    Crypto(#[from] ng_crypto::CryptoError),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Sync(#[from] ng_sync::SyncError),
}
