//! Netground v1 wire format. Each ordered log slot is either a control
//! record or one authenticated page of at most eight encrypted chunks.
use crate::{P2pError, P2pResult};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ng_crypto::{EpochBundle, HybridSignature};
use ng_social::SignedSocialEvent;
use ng_vcs::{EncryptedBlobChunk, SignedManifest};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use uuid::Uuid;

pub type Hash = [u8; 32];
pub const NETGROUND_P2P_ALPN: &[u8] = b"/netground/p2p/1";
pub const MAX_CONTROL_RPC_BYTES: usize = 1 << 20;
pub const MAX_BLOB_RPC_BYTES: usize = 12 << 20;
pub const MAX_CHUNK_ENVELOPE_BYTES: usize = (1 << 20) + (64 << 10);
pub const MAX_BLOBS_PER_PAGE: usize = 8;
pub const MAX_GOSSIP_MSG_BYTES: usize = 16 << 10;
pub const RPC_TIMEOUT: Duration = Duration::from_secs(30);
const TICKET_PREFIX: &str = "ngp2p1:";
const MAX_TICKET_BYTES: usize = 16 << 10;

pub fn repo_gossip_topic_id(repo_id: Uuid) -> Hash {
    blake3::derive_key("netground-v1-repo-gossip-topic", repo_id.as_bytes())
}

pub fn epoch_bundle_hash(epoch: &EpochBundle) -> Hash {
    *blake3::hash(&postcard::to_stdvec(epoch).expect("serializable epoch bundle")).as_bytes()
}

pub fn ciphertext_hash(chunk: &EncryptedBlobChunk) -> Hash {
    *blake3::hash(&postcard::to_stdvec(&chunk.envelope).expect("serializable envelope")).as_bytes()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTicketPayload {
    pub addr: iroh::EndpointAddr,
    pub repo_id: Option<Uuid>,
    pub epoch0_hash: Option<Hash>,
}
impl PeerTicketPayload {
    pub fn encode(&self) -> P2pResult<String> {
        if self.repo_id.is_some() != self.epoch0_hash.is_some() {
            return Err(P2pError::Invalid("incomplete repo ticket".into()));
        }
        let ticket = format!(
            "{TICKET_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(postcard::to_stdvec(self)?)
        );
        if ticket.len() > MAX_TICKET_BYTES {
            return Err(P2pError::Invalid("ticket too long".into()));
        }
        Ok(ticket)
    }
    pub fn decode(ticket: &str) -> P2pResult<Self> {
        let invalid = || P2pError::Invalid("invalid peer ticket".into());
        if ticket.len() > MAX_TICKET_BYTES {
            return Err(invalid());
        }
        let buf = URL_SAFE_NO_PAD
            .decode(ticket.strip_prefix(TICKET_PREFIX).ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        let decoded: Self = postcard::from_bytes(&buf)?;
        if decoded.encode()? != ticket {
            return Err(invalid());
        }
        Ok(decoded)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct StreamId {
    pub author_pubkey_hash: Hash,
    pub device_id: Uuid,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pManifestEnvelope {
    pub device_id: Uuid,
    pub manifest: SignedManifest,
}
impl P2pManifestEnvelope {
    pub fn stream(&self) -> StreamId {
        StreamId {
            author_pubkey_hash: self.manifest.author_pubkey_hash,
            device_id: self.device_id,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct P2pSocialEnvelope {
    pub device_id: Uuid,
    pub event: SignedSocialEvent,
}
impl P2pSocialEnvelope {
    pub fn stream(&self) -> StreamId {
        StreamId {
            author_pubkey_hash: self.event.author_pubkey_hash,
            device_id: self.device_id,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBlobBatch {
    pub repo_id: Uuid,
    pub epoch: u64,
    pub stream: StreamId,
    pub chunks: Vec<EncryptedBlobChunk>,
    pub signature: HybridSignature,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
// Owned wire values are processed one at a time, without a second heap allocation.
#[allow(clippy::large_enum_variant)]
pub enum EquivocationProof {
    EpochConflict(EpochBundle, EpochBundle),
    ManifestConflict(P2pManifestEnvelope, P2pManifestEnvelope),
    SocialConflict(P2pSocialEnvelope, P2pSocialEnvelope),
}
impl EquivocationProof {
    pub fn repo_id(&self) -> Uuid {
        match self {
            Self::EpochConflict(a, _) => a.repo_id,
            Self::ManifestConflict(a, _) => a.manifest.repo_id,
            Self::SocialConflict(a, _) => a.event.repo_id,
        }
    }
    pub fn epoch(&self) -> u64 {
        match self {
            Self::EpochConflict(a, _) => a.epoch,
            Self::ManifestConflict(a, b) => a.manifest.epoch.max(b.manifest.epoch),
            Self::SocialConflict(a, b) => a.event.epoch.max(b.event.epoch),
        }
    }
    pub fn stream(&self) -> Option<StreamId> {
        match self {
            Self::EpochConflict(..) => None,
            Self::ManifestConflict(a, _) => Some(a.stream()),
            Self::SocialConflict(a, _) => Some(a.stream()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
// Owned wire values are processed one at a time, without a second heap allocation.
#[allow(clippy::large_enum_variant)]
pub enum Record {
    Epoch(EpochBundle),
    Blobs(SignedBlobBatch),
    Manifest(P2pManifestEnvelope),
    Social(P2pSocialEnvelope),
    Proof(EquivocationProof),
}

impl Record {
    pub fn repo_id(&self) -> Uuid {
        match self {
            Self::Epoch(a) => a.repo_id,
            Self::Blobs(a) => a.repo_id,
            Self::Manifest(a) => a.manifest.repo_id,
            Self::Social(a) => a.event.repo_id,
            Self::Proof(a) => a.repo_id(),
        }
    }
    pub fn epoch(&self) -> u64 {
        match self {
            Self::Epoch(a) => a.epoch,
            Self::Blobs(a) => a.epoch,
            Self::Manifest(a) => a.manifest.epoch,
            Self::Social(a) => a.event.epoch,
            Self::Proof(a) => a.epoch(),
        }
    }
    pub fn stream(&self) -> Option<StreamId> {
        match self {
            Self::Epoch(_) => None,
            Self::Blobs(a) => Some(a.stream),
            Self::Manifest(a) => Some(a.stream()),
            Self::Social(a) => Some(a.stream()),
            Self::Proof(a) => a.stream(),
        }
    }
}

// A request/response carries at most one owned message at a time; chunk
// ciphertexts and signature bytes are already heap-backed within a record.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum P2pRequest {
    GetRepoSummary {
        repo_id: Uuid,
    },
    FetchId {
        repo_id: Uuid,
        index: u64,
    },
    Has {
        repo_id: Uuid,
        hash: Hash,
    },
    FetchRecord {
        repo_id: Uuid,
        index: u64,
    },
    Push(Record),
    FetchProfiles {
        repo_id: Uuid,
        author: Hash,
        epoch: u64,
        after: u64,
        request: bool,
    },
    PushProfiles(ng_sync::profile_sync::ProfilePacket),
    SupportsChatModeration {
        repo_id: Uuid,
    },
    PushHistory {
        records: Vec<Record>,
        continuation: Record,
    },
    SupportsChatChannels {
        repo_id: Uuid,
    },
}
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum P2pResponse {
    Summary {
        count: u64,
        latest_epoch: Option<u64>,
    },
    Id {
        hash: Hash,
        blob: bool,
    },
    Present(bool),
    Record(Record),
    Ok,
    StaleEpoch {
        latest_epoch: u64,
    },
    Error(String),
    Profiles(Option<ng_sync::profile_sync::ProfilePacket>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GossipAnnouncement {
    Updated { repo_id: Uuid },
    EquivocationObserved { repo_id: Uuid },
}
impl GossipAnnouncement {
    pub fn repo_id(&self) -> Uuid {
        match self {
            Self::Updated { repo_id } | Self::EquivocationObserved { repo_id } => *repo_id,
        }
    }
}
