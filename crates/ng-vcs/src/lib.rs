//! Encrypted Git-compatible chunk packing, repo manifests, and gitoxide bridge for Netground.

use blake3 as _;
use chrono as _;
use gix as _;
use ng_crypto as _;
use postcard as _;
use serde as _;
use thiserror as _;
use uuid as _;
use zeroize as _;

pub const MAX_CHUNK_BYTES: usize = 1024 * 1024;
