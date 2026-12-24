//! Local anti-rollback and equivocation pinning for repository manifests and social feeds.

use ng_social::SignedSocialEvent;
use ng_vcs::SignedManifest;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::SyncError;

/// Persisted client-side high-water mark used to detect server rollback and equivocation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalStatePin {
    pub repo_id: Uuid,
    pub manifest_epoch: u64,
    pub manifest_seq: u64,
    pub manifest_hash: [u8; 32],
    pub social_seq: u64,
    pub social_hash: Option<[u8; 32]>,
}

impl LocalStatePin {
    /// Initialize an unpinned state tracker for `repo_id`.
    pub fn new(repo_id: Uuid) -> Self {
        Self {
            repo_id,
            manifest_epoch: 0,
            manifest_seq: 0,
            manifest_hash: [0u8; 32],
            social_seq: 0,
            social_hash: None,
        }
    }

    /// Verify `manifest` against the pinned manifest state and advance on valid progression.
    ///
    /// Rejects repo mismatch, epoch rollback, sequence rollback, same-sequence equivocation,
    /// and broken `prev_state_hash` linkage when advancing by `+1`. Does not mutate `self` on
    /// error.
    ///
    /// As a V1 single-latest-manifest trade-off (because `GET /v1/repos/{repo_id}/manifest/latest`
    /// returns only the head manifest rather than intermediate manifests), skip-ahead when
    /// `manifest.seq > self.manifest_seq + 1` is allowed provided `manifest.epoch >= self.manifest_epoch`
    /// and `manifest.prev_state_hash.is_some()`.
    ///
    /// # Security Precondition
    ///
    /// Callers MUST verify the manifest's hybrid PQC signature, AEAD/AAD binding, and active
    /// repository membership BEFORE calling this method. Advancing the pin with an unverified
    /// manifest (for example, `seq = u64::MAX`) will permanently lock out valid subsequent updates.
    pub fn verify_and_advance_manifest(
        &mut self,
        manifest: &SignedManifest,
    ) -> Result<(), SyncError> {
        if manifest.repo_id != self.repo_id {
            return Err(SyncError::Protocol(format!(
                "manifest repo_id mismatch: pinned {}, received {}",
                self.repo_id, manifest.repo_id
            )));
        }

        let received_hash = manifest.state_hash();
        let is_unpinned = self.manifest_seq == 0 && self.manifest_hash == [0u8; 32];

        if is_unpinned {
            if manifest.seq == 0 && manifest.prev_state_hash.is_some() {
                return Err(SyncError::Protocol(
                    "genesis manifest seq 0 must have prev_state_hash == None".into(),
                ));
            }
            self.manifest_epoch = manifest.epoch;
            self.manifest_seq = manifest.seq;
            self.manifest_hash = received_hash;
            return Ok(());
        }

        if manifest.epoch < self.manifest_epoch || manifest.seq < self.manifest_seq {
            return Err(SyncError::RollbackDetected {
                pinned_seq: self.manifest_seq,
                received_seq: manifest.seq,
            });
        }

        if manifest.seq == self.manifest_seq {
            if received_hash != self.manifest_hash || manifest.epoch != self.manifest_epoch {
                return Err(SyncError::EquivocationDetected {
                    seq: manifest.seq,
                    pinned_hash: self.manifest_hash,
                    received_hash,
                });
            }
            return Ok(());
        }

        if Some(manifest.seq) == self.manifest_seq.checked_add(1) {
            if manifest.prev_state_hash != Some(self.manifest_hash) {
                return Err(SyncError::Protocol(format!(
                    "broken manifest chain at seq {}: prev_state_hash does not match pinned seq {}",
                    manifest.seq, self.manifest_seq
                )));
            }
        } else if manifest.prev_state_hash.is_none() {
            return Err(SyncError::Protocol(format!(
                "non-genesis manifest at seq {} must include prev_state_hash",
                manifest.seq
            )));
        }

        self.manifest_epoch = manifest.epoch;
        self.manifest_seq = manifest.seq;
        self.manifest_hash = received_hash;
        Ok(())
    }

    /// Verify `event` against the pinned social event state and advance on valid sequential
    /// progression.
    ///
    /// Rejects repo mismatch, sequence rollback, same-sequence equivocation, sequence gaps
    /// (`event.seq != self.social_seq + 1`), and broken `prev_event_hash` linkage once pinned.
    /// Unlinked skip-ahead is disallowed so a server cannot silently withhold intermediate social
    /// events fetched incrementally via `GET /v1/repos/{repo_id}/social?since={seq}`. Does not
    /// mutate `self` on error.
    ///
    /// # Security Precondition
    ///
    /// Callers MUST verify the event's hybrid PQC signature, AEAD/AAD binding, and active
    /// repository membership BEFORE calling this method. Advancing the pin with an unverified
    /// event (for example, `seq = u64::MAX`) will permanently lock out valid subsequent updates.
    pub fn verify_and_advance_social(
        &mut self,
        event: &SignedSocialEvent,
    ) -> Result<(), SyncError> {
        if event.repo_id != self.repo_id {
            return Err(SyncError::Protocol(format!(
                "social event repo_id mismatch: pinned {}, received {}",
                self.repo_id, event.repo_id
            )));
        }

        let received_hash = event.event_hash();
        let Some(pinned_hash) = self.social_hash else {
            if event.seq == 0 && event.prev_event_hash.is_some() {
                return Err(SyncError::Protocol(
                    "genesis social event seq 0 must have prev_event_hash == None".into(),
                ));
            }
            self.social_seq = event.seq;
            self.social_hash = Some(received_hash);
            return Ok(());
        };

        if event.seq < self.social_seq {
            return Err(SyncError::RollbackDetected {
                pinned_seq: self.social_seq,
                received_seq: event.seq,
            });
        }

        if event.seq == self.social_seq {
            if received_hash != pinned_hash {
                return Err(SyncError::EquivocationDetected {
                    seq: event.seq,
                    pinned_hash,
                    received_hash,
                });
            }
            return Ok(());
        }

        if Some(event.seq) != self.social_seq.checked_add(1) {
            return Err(SyncError::Protocol(format!(
                "social event sequence gap: pinned seq {}, received seq {}",
                self.social_seq, event.seq
            )));
        }

        if event.prev_event_hash != Some(pinned_hash) {
            return Err(SyncError::Protocol(format!(
                "broken social chain at seq {}: prev_event_hash does not match pinned seq {}",
                event.seq, self.social_seq
            )));
        }

        self.social_seq = event.seq;
        self.social_hash = Some(received_hash);
        Ok(())
    }
}
