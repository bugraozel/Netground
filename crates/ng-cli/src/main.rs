use chrono as _;
use clap as _;
use ng_crypto as _;
use ng_social as _;
use ng_sync as _;
use ng_vcs as _;
use serde_json as _;
use thiserror as _;
use tokio as _;
use uuid as _;

fn main() {
    println!("ng v{}", ng_core::CORE_VERSION);
}
