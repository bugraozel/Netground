//! CMT-4 AEAD-encrypted append-only local audit log for MCP tool and resource invocations.

use std::fmt;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use ng_crypto::{
    open_envelope, seal_envelope, AadContext, DeviceIdentity, EncryptedEnvelope, ObjectType,
    PROTOCOL_VERSION,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::McpError;

/// File name under `<state_dir>` storing encrypted MCP audit log records.
pub const AUDIT_LOG_FILE_NAME: &str = "mcp_audit.log";

/// BLAKE3 `derive_key` domain string for deriving the local audit log symmetric key.
pub const AUDIT_KEY_DOMAIN: &str = "netground-v1-local-audit-log";

const RECORD_LEN_HEADER_BYTES: usize = 4;
const MAX_AUDIT_RECORD_BYTES: usize = 1024 * 1024;
const MAX_AUDIT_LOG_BYTES: u64 = 128 * 1024 * 1024;

/// Derive the 32-byte symmetric audit log key from a local [`DeviceIdentity`].
pub fn derive_audit_key(device: &DeviceIdentity) -> Zeroizing<[u8; 32]> {
    device.derive_local_subkey(AUDIT_KEY_DOMAIN)
}

/// Outcome recorded for each MCP tool or resource invocation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDecision {
    Allowed,
    Approved,
    DeniedByHuman,
    BlockedByPolicy,
    Failed,
}

/// Single decrypted entry stored inside [`EncryptedAuditLog`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp_unix: i64,
    pub agent_id: String,
    pub repo_id: Option<Uuid>,
    pub action: String,
    pub required_tier: String,
    pub decision: AuditDecision,
    pub detail: String,
}

/// Append-only local audit log sealed with CMT-4 `EncryptedEnvelope` records.
///
/// Each record is framed as `u32 LE len || postcard(EncryptedEnvelope)` bound to
/// `AadContext { protocol_version: PROTOCOL_VERSION, repo_id: Uuid::nil(), epoch: seq, object_type: ObjectType::AuditLog }`.
pub struct EncryptedAuditLog {
    path: PathBuf,
    key: Zeroizing<[u8; 32]>,
    lock: Mutex<()>,
}

impl fmt::Debug for EncryptedAuditLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EncryptedAuditLog")
            .field("path", &self.path)
            .field("key", &"[REDACTED]")
            .finish()
    }
}

impl EncryptedAuditLog {
    /// Create an encrypted audit log handle backed by `<state_dir>/mcp_audit.log`.
    pub fn new(state_dir: impl Into<PathBuf>, key: Zeroizing<[u8; 32]>) -> Self {
        Self {
            path: state_dir.into().join(AUDIT_LOG_FILE_NAME),
            key,
            lock: Mutex::new(()),
        }
    }

    /// Create an encrypted audit log handle deriving the symmetric key from `device`.
    pub fn from_device(state_dir: impl Into<PathBuf>, device: &DeviceIdentity) -> Self {
        Self::new(state_dir, derive_audit_key(device))
    }

    /// Return the full path to `mcp_audit.log`.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Verify existing log integrity, assign the next strictly monotonic `seq` (`1..=N`),
    /// seal `entry` under CMT-4 AEAD, append it atomically to disk, and return the sealed entry.
    pub fn append(&self, mut entry: AuditEntry) -> Result<AuditEntry, McpError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| McpError::AuditIntegrityFailed("audit log lock poisoned".into()))?;

        let existing = self.read_all_unlocked()?;
        let next_seq = (existing.len() as u64)
            .checked_add(1)
            .ok_or_else(|| McpError::AuditIntegrityFailed("audit sequence overflow".into()))?;
        entry.seq = next_seq;

        let plaintext = Zeroizing::new(postcard::to_stdvec(&entry).map_err(|e| {
            McpError::AuditIntegrityFailed(format!("failed to encode audit entry: {e}"))
        })?);
        let aad = audit_aad(next_seq);
        let env = seal_envelope(&self.key, aad, &plaintext).map_err(|e| {
            McpError::AuditIntegrityFailed(format!("failed to seal audit entry: {e}"))
        })?;
        let env_bytes = postcard::to_stdvec(&env).map_err(|e| {
            McpError::AuditIntegrityFailed(format!("failed to encode audit envelope: {e}"))
        })?;

        if env_bytes.is_empty() || env_bytes.len() > MAX_AUDIT_RECORD_BYTES {
            return Err(McpError::AuditIntegrityFailed(format!(
                "audit record size {} out of bounds (1..={MAX_AUDIT_RECORD_BYTES})",
                env_bytes.len()
            )));
        }
        let rec_len = u32::try_from(env_bytes.len())
            .map_err(|_| McpError::AuditIntegrityFailed("audit record length overflow".into()))?;

        let mut frame = Vec::with_capacity(RECORD_LEN_HEADER_BYTES + env_bytes.len());
        frame.extend_from_slice(&rec_len.to_le_bytes());
        frame.extend_from_slice(&env_bytes);

        if let Some(parent) = self.path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }

        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&self.path)?;
        file.write_all(&frame)?;
        file.flush()?;
        file.sync_all()?;

        Ok(entry)
    }

    /// Read, decrypt, and verify every record in `<state_dir>/mcp_audit.log`.
    ///
    /// Fails with [`McpError::AuditIntegrityFailed`] on any truncation, trailing garbage,
    /// invalid length, reorder, replay, sequence mismatch, wrong key, or bit-flip.
    pub fn read_all(&self) -> Result<Vec<AuditEntry>, McpError> {
        let _guard = self
            .lock
            .lock()
            .map_err(|_| McpError::AuditIntegrityFailed("audit log lock poisoned".into()))?;
        self.read_all_unlocked()
    }

    fn read_all_unlocked(&self) -> Result<Vec<AuditEntry>, McpError> {
        let meta = match std::fs::metadata(&self.path) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(McpError::Io(err)),
        };
        if meta.len() > MAX_AUDIT_LOG_BYTES {
            return Err(McpError::AuditIntegrityFailed(format!(
                "audit log exceeds maximum size of {MAX_AUDIT_LOG_BYTES} bytes"
            )));
        }

        let data = match std::fs::read(&self.path) {
            Ok(data) => data,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(McpError::Io(err)),
        };

        let mut entries = Vec::new();
        let mut offset = 0usize;
        let mut expected_seq = 1u64;

        while offset < data.len() {
            let remaining = data.len() - offset;
            if remaining < RECORD_LEN_HEADER_BYTES {
                return Err(McpError::AuditIntegrityFailed(format!(
                    "truncated length header at offset {offset} (seq {expected_seq})"
                )));
            }
            let len_bytes: [u8; RECORD_LEN_HEADER_BYTES] = data
                [offset..offset + RECORD_LEN_HEADER_BYTES]
                .try_into()
                .map_err(|_| McpError::AuditIntegrityFailed("invalid length header".into()))?;
            let rec_len = u32::from_le_bytes(len_bytes) as usize;
            if rec_len == 0 || rec_len > MAX_AUDIT_RECORD_BYTES {
                return Err(McpError::AuditIntegrityFailed(format!(
                    "invalid record length {rec_len} at seq {expected_seq}"
                )));
            }

            let payload_start = offset + RECORD_LEN_HEADER_BYTES;
            if data.len() - payload_start < rec_len {
                return Err(McpError::AuditIntegrityFailed(format!(
                    "truncated record payload at seq {expected_seq}"
                )));
            }
            let rec_bytes = &data[payload_start..payload_start + rec_len];

            let (env, trailing) = postcard::take_from_bytes::<EncryptedEnvelope>(rec_bytes)
                .map_err(|e| {
                    McpError::AuditIntegrityFailed(format!(
                        "invalid envelope encoding at seq {expected_seq}: {e}"
                    ))
                })?;
            if !trailing.is_empty() {
                return Err(McpError::AuditIntegrityFailed(format!(
                    "trailing bytes in audit record at seq {expected_seq}"
                )));
            }

            let expected_aad = audit_aad(expected_seq);
            let plaintext =
                Zeroizing::new(open_envelope(&self.key, &expected_aad, &env).map_err(|_| {
                    McpError::AuditIntegrityFailed(format!(
                        "authentication failed at seq {expected_seq}"
                    ))
                })?);

            let (entry, entry_trailing) = postcard::take_from_bytes::<AuditEntry>(&plaintext)
                .map_err(|e| {
                    McpError::AuditIntegrityFailed(format!(
                        "invalid audit entry encoding at seq {expected_seq}: {e}"
                    ))
                })?;
            if !entry_trailing.is_empty() {
                return Err(McpError::AuditIntegrityFailed(format!(
                    "trailing bytes in audit entry at seq {expected_seq}"
                )));
            }
            if entry.seq != expected_seq {
                return Err(McpError::AuditIntegrityFailed(format!(
                    "sequence mismatch: expected {expected_seq}, got {}",
                    entry.seq
                )));
            }

            entries.push(entry);
            offset = payload_start + rec_len;
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or_else(|| McpError::AuditIntegrityFailed("audit sequence overflow".into()))?;
        }

        Ok(entries)
    }
}

fn audit_aad(seq: u64) -> AadContext {
    AadContext {
        protocol_version: PROTOCOL_VERSION,
        repo_id: Uuid::nil(),
        epoch: seq,
        object_type: ObjectType::AuditLog,
    }
}
