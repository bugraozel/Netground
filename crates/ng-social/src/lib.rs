//! Encrypted team social feed DAG (CommitPing, ChatNote, ReviewComment) for Netground.

use blake3 as _;
use chrono as _;
use ng_crypto as _;
use postcard as _;
use serde as _;
use thiserror as _;
use uuid as _;

pub const SOCIAL_PROTOCOL_VERSION: u8 = 1;
