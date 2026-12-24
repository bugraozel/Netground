//! Core Netground client orchestrator, vault, approval gates, local store, and cold backups.

use async_trait as _;
use blake3 as _;
use chrono as _;
use keyring as _;
use ng_crypto as _;
use ng_social as _;
use ng_sync as _;
use ng_vcs as _;
use postcard as _;
use serde as _;
use serde_json as _;
use thiserror as _;
use tokio as _;
use uuid as _;
use zeroize as _;

pub const CORE_VERSION: &str = env!("CARGO_PKG_VERSION");
