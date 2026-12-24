//! SyncTransport abstraction, anti-rollback pinning, and HTTP/WebSocket client for Netground.

use async_trait as _;
use chrono as _;
use ng_crypto as _;
use ng_social as _;
use ng_vcs as _;
use postcard as _;
use reqwest as _;
use serde as _;
use serde_json as _;
use thiserror as _;
use tokio as _;
use tokio_tungstenite as _;
use uuid as _;

pub const SYNC_PROTOCOL_VERSION: u8 = 1;
