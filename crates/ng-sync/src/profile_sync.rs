//! Opaque, bounded profile registry delivery. Clients still verify the complete
//! authorization and revision chain after decrypting a packet.

use ng_crypto::{
    DeviceIdentity, EncryptedEnvelope, EpochBundle, HybridSignature, ObjectType, Role,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::SyncError;

const DOMAIN: &str = "netground-v1-profile-mailbox";
pub const MAX_PROFILE_PACKET_BYTES: usize = (8 << 20) + (8 << 10);
pub const PROFILE_ROUTE: &str = "/repos/{repo_id}/profiles/{author}";
pub const PROFILE_UPLOAD_ROUTE: &str = "/repos/{repo_id}/profiles";
pub const MAX_PROFILE_REQUEST_BYTES: usize = 8 << 10;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfilePacket {
    pub repo_id: Uuid,
    pub epoch: u64,
    pub author: [u8; 32],
    pub device: Uuid,
    pub revision: u64,
    pub envelope: EncryptedEnvelope,
    signature: HybridSignature,
}

impl ProfilePacket {
    pub fn sign(
        epoch: &EpochBundle,
        author: [u8; 32],
        device: &DeviceIdentity,
        revision: u64,
        envelope: EncryptedEnvelope,
    ) -> Result<Self, SyncError> {
        let signed = postcard::to_stdvec(&(
            epoch.repo_id,
            epoch.epoch,
            author,
            device.device_id,
            revision,
            &envelope,
        ))
        .map_err(|error| SyncError::Protocol(error.to_string()))?;
        Ok(Self {
            repo_id: epoch.repo_id,
            epoch: epoch.epoch,
            author,
            device: device.device_id,
            revision,
            envelope,
            signature: device.signing.sign(DOMAIN, &signed),
        })
    }

    pub fn is_request(&self) -> bool {
        self.envelope.aad.object_type == ObjectType::ProjectProfileRequest
    }

    pub fn verify(&self, epoch: &EpochBundle) -> Result<(), SyncError> {
        let request = self.is_request();
        if self.repo_id != epoch.repo_id
            || self.epoch != epoch.epoch
            || self.revision == 0
            || self.revision > i64::MAX as u64
            || self.envelope.ciphertext.len() > MAX_PROFILE_PACKET_BYTES
            || request && self.envelope.ciphertext.len() > MAX_PROFILE_REQUEST_BYTES
            || !request && self.envelope.aad.object_type != ObjectType::ProjectProfiles
            || self.envelope.aad.repo_id != self.repo_id
            || self.envelope.aad.epoch != self.epoch
        {
            return Err(SyncError::Protocol("invalid profile packet".into()));
        }
        let device = epoch
            .members
            .iter()
            .find_map(|member| {
                if member.user_pubkey_hash == self.author && (request || member.role == Role::Admin)
                {
                    member
                        .devices
                        .iter()
                        .find(|device| device.device_id == self.device)
                } else {
                    None
                }
            })
            .ok_or(SyncError::Forbidden)?;
        let signed = postcard::to_stdvec(&(
            self.repo_id,
            self.epoch,
            self.author,
            self.device,
            self.revision,
            &self.envelope,
        ))
        .map_err(|error| SyncError::Protocol(error.to_string()))?;
        device
            .signing_vk
            .verify(DOMAIN, &signed, &self.signature)
            .map_err(|_| SyncError::Forbidden)
    }
}
