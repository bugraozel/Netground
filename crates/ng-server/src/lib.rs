//! Zero-Knowledge relay and encrypted blob storage server for Netground.

use axum as _;
use chrono as _;
use clap as _;
use ng_crypto as _;
use ng_social as _;
use ng_sync as _;
use ng_vcs as _;
use serde as _;
use serde_json as _;
use sqlx as _;
use thiserror as _;
use tokio as _;
use uuid as _;

pub const SERVER_VERSION: &str = env!("CARGO_PKG_VERSION");
