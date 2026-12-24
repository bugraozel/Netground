//! Hybrid Post-Quantum Cryptography primitives and identity/epoch state for Netground.

// Workspace bootstrap references to verify dependency linkage until Task 1 implements modules.
use argon2 as _;
use blake3 as _;
use chacha20poly1305 as _;
use chrono as _;
use ed25519_dalek as _;
use ml_dsa as _;
use ml_kem as _;
use postcard as _;
use rand as _;
use serde as _;
use serde_json as _;
use thiserror as _;
use uuid as _;
use x25519_dalek as _;
use zeroize as _;

pub const PROTOCOL_VERSION: u8 = 1;
