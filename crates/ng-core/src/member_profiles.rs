//! Project profile claims, independent of membership and permission grants.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};

use ng_crypto::{
    DeviceIdentity, DevicePublicBundle, EpochBundle, HybridSignature, HybridVerifyingKey, Role,
};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::store::{verify_epoch_chain, write_file_atomic_with_mode, MemberProfileDraft};
use crate::CoreError;

const REQUEST_DOMAIN: &str = "netground-v1-project-profile-request";
const CONFIRM_DOMAIN: &str = "netground-v1-project-profile-confirmation";
const MAX_REGISTRY_BYTES: u64 = 8 * 1024 * 1024;

type Digest = [u8; 32];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileRequest {
    claim: Claim,
    signature: HybridSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Claim {
    project: Uuid,
    epoch: u64,
    epoch_hash: Digest,
    member: Digest,
    device: Uuid,
    previous_profile: Option<Digest>,
    profile: MemberProfileDraft,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Confirmation {
    previous: Option<Digest>,
    change: RegistryChange,
    signature: HybridSignature,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum RegistryChange {
    Profile(ProfileRequest),
    Handover {
        project: Uuid,
        epoch: u64,
        epoch_hash: Digest,
        member: Digest,
        device: Uuid,
    },
}

impl RegistryChange {
    fn epoch(&self) -> u64 {
        match self {
            Self::Profile(request) => request.claim.epoch,
            Self::Handover { epoch, .. } => *epoch,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Snapshot {
    version: u8,
    project: Uuid,
    history: Vec<Confirmation>,
}

#[derive(Default)]
struct Replay {
    tip: Option<Digest>,
    epoch: u64,
    revisions: HashMap<Digest, Digest>,
    profiles: HashMap<Digest, MemberProfileDraft>,
    owners: HashMap<String, Digest>,
    publisher: Option<(Digest, DevicePublicBundle)>,
}

/// The founding administrator's original device starts as the sole registry writer.
/// The active writer can transfer responsibility to another current admin device.
pub struct ProfileRegistry<'a> {
    path: PathBuf,
    epochs: &'a [EpochBundle],
    project: Uuid,
}

impl<'a> ProfileRegistry<'a> {
    pub fn new(base_dir: &Path, epochs: &'a [EpochBundle]) -> Result<Self, CoreError> {
        let genesis = epochs
            .first()
            .ok_or_else(|| invalid("Proje üyeliği bulunamadı."))?;
        let project = genesis.repo_id;
        verify_epoch_chain(project, &[], epochs)?;
        Ok(Self {
            path: base_dir
                .join("project-profiles")
                .join(project.to_string())
                .join("v1.bin"),
            epochs,
            project,
        })
    }

    pub fn profiles(&self) -> Result<HashMap<Digest, MemberProfileDraft>, CoreError> {
        Ok(self.replay(&self.read()?)?.profiles)
    }

    pub fn can_confirm(&self, device: &DeviceIdentity) -> bool {
        self.read()
            .and_then(|snapshot| self.replay(&snapshot))
            .is_ok_and(|state| self.check_publisher(&state, device).is_ok())
    }

    pub fn request(
        &self,
        member: Digest,
        device: &DeviceIdentity,
        profile: MemberProfileDraft,
    ) -> Result<ProfileRequest, CoreError> {
        let epoch = self.current_epoch();
        let state = self.replay(&self.read()?)?;
        let claim = Claim {
            project: self.project,
            epoch: epoch.epoch,
            epoch_hash: epoch.transition_hash(),
            member,
            device: device.device_id,
            previous_profile: state.revisions.get(&member).copied(),
            profile,
        };
        if self.requester(epoch, &claim)? != device.signing.verifying_key() {
            return Err(invalid("Bu cihazın proje üyeliği doğrulanamadı."));
        }
        state.check_username(&claim)?;
        let signature = device.signing.sign(REQUEST_DOMAIN, &encode(&claim)?);
        Ok(ProfileRequest { claim, signature })
    }

    pub fn confirm(
        &self,
        request: &ProfileRequest,
        device: &DeviceIdentity,
    ) -> Result<(), CoreError> {
        let _lock = self.lock()?;
        let mut snapshot = self.read()?;
        let mut state = self.replay(&snapshot)?;
        let epoch = self.current_epoch();
        self.check_publisher(&state, device)?;
        if request.claim.epoch != epoch.epoch {
            return Err(invalid(
                "Proje üyeliği değişti. İsteği güncel üyelikle yeniden hazırla.",
            ));
        }
        if snapshot
            .history
            .last()
            .is_some_and(|entry| matches!(&entry.change, RegistryChange::Profile(previous) if previous == request))
        {
            return Ok(());
        }
        self.check_request(&state, request, epoch)?;
        if state.profiles.get(&request.claim.member) == Some(&request.claim.profile) {
            return Ok(());
        }
        self.append(
            &mut snapshot,
            &mut state,
            RegistryChange::Profile(request.clone()),
            device,
        )
    }

    pub fn handover(
        &self,
        device: &DeviceIdentity,
        next_member: Digest,
        next_device: Uuid,
    ) -> Result<(), CoreError> {
        let _lock = self.lock()?;
        let mut snapshot = self.read()?;
        let mut state = self.replay(&snapshot)?;
        self.check_publisher(&state, device)?;
        let epoch = self.current_epoch();
        self.append(
            &mut snapshot,
            &mut state,
            RegistryChange::Handover {
                project: self.project,
                epoch: epoch.epoch,
                epoch_hash: epoch.transition_hash(),
                member: next_member,
                device: next_device,
            },
            device,
        )
    }

    pub fn export(&self) -> Result<Vec<u8>, CoreError> {
        let snapshot = self.read()?;
        self.replay(&snapshot)?;
        encode(&snapshot)
    }

    pub fn import(&self, bytes: &[u8]) -> Result<(), CoreError> {
        let incoming = decode(bytes)?;
        let _lock = self.lock()?;
        let stored = self.read()?;
        self.replay(&stored)?;
        if !incoming.history.starts_with(&stored.history) {
            return Err(invalid("Profil kaydı eski veya yerel kayıtla çakışıyor."));
        }
        self.replay(&incoming)?;
        if incoming == stored {
            return Ok(());
        }
        self.write(&incoming)
    }

    fn current_epoch(&self) -> &EpochBundle {
        &self.epochs[self.epochs.len() - 1]
    }

    fn founding_publisher(&self) -> Option<(Digest, DevicePublicBundle)> {
        let genesis = &self.epochs[0];
        let founder = genesis.members.iter().find(|entry| {
            entry.role == Role::Admin && entry.user_pubkey_hash == genesis.author_pubkey_hash
        });
        match founder {
            Some(entry) => match entry.devices.as_slice() {
                [device] => Some((entry.user_pubkey_hash, device.clone())),
                _ => None,
            },
            None => None,
        }
    }

    fn check_publisher(&self, state: &Replay, device: &DeviceIdentity) -> Result<(), CoreError> {
        let key = state.publisher_key(self.current_epoch())?;
        if key != device.signing.verifying_key()
            || !state
                .publisher
                .as_ref()
                .is_some_and(|(_, bundle)| bundle.device_id == device.device_id)
        {
            return Err(invalid(
                "Kullanıcı adlarını projenin kayıtlı onay cihazı onaylayabilir.",
            ));
        }
        Ok(())
    }

    fn append(
        &self,
        snapshot: &mut Snapshot,
        state: &mut Replay,
        change: RegistryChange,
        device: &DeviceIdentity,
    ) -> Result<(), CoreError> {
        let previous = state.tip;
        let signature = device
            .signing
            .sign(CONFIRM_DOMAIN, &encode(&(previous, &change))?);
        let confirmation = Confirmation {
            change,
            previous,
            signature,
        };
        state.apply(self.current_epoch(), &confirmation)?;
        snapshot.history.push(confirmation);
        self.write(snapshot)
    }

    fn requester<'e>(
        &self,
        epoch: &'e EpochBundle,
        claim: &Claim,
    ) -> Result<&'e HybridVerifyingKey, CoreError> {
        epoch
            .members
            .iter()
            .find(|entry| entry.user_pubkey_hash == claim.member)
            .and_then(|entry| {
                entry
                    .devices
                    .iter()
                    .find(|device| device.device_id == claim.device)
            })
            .map(|device| &device.signing_vk)
            .ok_or_else(|| invalid("Bu cihazın proje üyeliği doğrulanamadı."))
    }

    fn check_request(
        &self,
        state: &Replay,
        request: &ProfileRequest,
        epoch: &EpochBundle,
    ) -> Result<(), CoreError> {
        let claim = &request.claim;
        if claim.project != self.project
            || claim.epoch_hash != epoch.transition_hash()
            || claim.previous_profile != state.revisions.get(&claim.member).copied()
        {
            return Err(invalid(
                "Profil isteği bu projenin güncel kaydına ait değil.",
            ));
        }
        let profile = &claim.profile;
        if MemberProfileDraft::new(&profile.display_name, &profile.requested_username)? != *profile
        {
            return Err(invalid("Profil isteğinin biçimi geçersiz."));
        }
        self.requester(epoch, claim)?.verify(
            REQUEST_DOMAIN,
            &encode(claim)?,
            &request.signature,
        )?;
        state.check_username(claim)
    }

    fn replay(&self, snapshot: &Snapshot) -> Result<Replay, CoreError> {
        if snapshot.version != 1 || snapshot.project != self.project {
            return Err(invalid(
                "Profil kaydı bu projeye veya desteklenen sürüme ait değil.",
            ));
        }
        let mut state = Replay {
            publisher: self.founding_publisher(),
            ..Replay::default()
        };
        for confirmation in &snapshot.history {
            let epoch_number = confirmation.change.epoch();
            if confirmation.previous != state.tip || epoch_number < state.epoch {
                return Err(invalid("Profil kayıt zincirinin sırası geçersiz."));
            }
            let epoch = self
                .epochs
                .iter()
                .find(|epoch| epoch.epoch == epoch_number)
                .ok_or_else(|| invalid("Önce projenin üyelik bilgilerini eşitle."))?;
            if let RegistryChange::Profile(request) = &confirmation.change {
                self.check_request(&state, request, epoch)?;
            }
            state.publisher_key(epoch)?.verify(
                CONFIRM_DOMAIN,
                &encode(&(confirmation.previous, &confirmation.change))?,
                &confirmation.signature,
            )?;
            state.apply(epoch, confirmation)?;
        }
        Ok(state)
    }

    fn read(&self) -> Result<Snapshot, CoreError> {
        match File::open(&self.path) {
            Ok(file) => {
                let mut bytes = Vec::new();
                file.take(MAX_REGISTRY_BYTES + 1).read_to_end(&mut bytes)?;
                decode(&bytes)
            }
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(Snapshot {
                version: 1,
                project: self.project,
                history: Vec::new(),
            }),
            Err(error) => Err(error.into()),
        }
    }

    fn write(&self, snapshot: &Snapshot) -> Result<(), CoreError> {
        let bytes = encode(snapshot)?;
        check_size(&bytes)?;
        write_file_atomic_with_mode(&self.path, &bytes, Some(0o600))
    }

    fn lock(&self) -> Result<File, CoreError> {
        let path = self.path.with_extension("lock");
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        lock.lock()?;
        Ok(lock)
    }
}

impl Replay {
    fn check_username(&self, claim: &Claim) -> Result<(), CoreError> {
        if self
            .owners
            .get(&claim.profile.requested_username)
            .is_some_and(|owner| *owner != claim.member)
        {
            return Err(invalid("Bu kullanıcı adı zaten kullanılıyor."));
        }
        Ok(())
    }

    fn publisher_key(&self, epoch: &EpochBundle) -> Result<&HybridVerifyingKey, CoreError> {
        let (member, device) = self
            .publisher
            .as_ref()
            .ok_or_else(|| invalid("Projenin tek bir kayıtlı onay cihazı bulunamadı."))?;
        if admin_device(epoch, member, device.device_id) != Some(device) {
            return Err(invalid("Projenin kayıtlı onay cihazı artık yetkili değil."));
        }
        Ok(&device.signing_vk)
    }

    fn apply(&mut self, epoch: &EpochBundle, confirmation: &Confirmation) -> Result<(), CoreError> {
        let revision = *blake3::hash(&encode(confirmation)?).as_bytes();
        match &confirmation.change {
            RegistryChange::Profile(request) => {
                let claim = &request.claim;
                if let Some(previous) = self.profiles.insert(claim.member, claim.profile.clone()) {
                    self.owners.remove(&previous.requested_username);
                }
                self.owners
                    .insert(claim.profile.requested_username.clone(), claim.member);
                self.revisions.insert(claim.member, revision);
            }
            RegistryChange::Handover {
                project,
                epoch_hash,
                member,
                device,
                ..
            } => {
                if *project != epoch.repo_id || *epoch_hash != epoch.transition_hash() {
                    return Err(invalid("Onay devri bu projenin üyeliğine ait değil."));
                }
                let next = admin_device(epoch, member, *device).ok_or_else(|| {
                    invalid("Onay görevi yalnızca kayıtlı bir yönetici cihazına devredilebilir.")
                })?;
                if self
                    .publisher
                    .as_ref()
                    .is_some_and(|(id, device)| id == member && device == next)
                {
                    return Err(invalid("Bu cihaz zaten onay görevini yürütüyor."));
                }
                self.publisher = Some((*member, next.clone()));
            }
        }
        self.tip = Some(revision);
        self.epoch = epoch.epoch;
        Ok(())
    }
}

fn admin_device<'a>(
    epoch: &'a EpochBundle,
    member: &Digest,
    device: Uuid,
) -> Option<&'a DevicePublicBundle> {
    epoch
        .members
        .iter()
        .find(|entry| &entry.user_pubkey_hash == member && entry.role == Role::Admin)?
        .devices
        .iter()
        .find(|entry| entry.device_id == device)
}

fn invalid(message: &str) -> CoreError {
    CoreError::InvalidArgument(message.into())
}

fn encode(value: &impl Serialize) -> Result<Vec<u8>, CoreError> {
    postcard::to_allocvec(value).map_err(|error| CoreError::Store(error.to_string()))
}

fn check_size(bytes: &[u8]) -> Result<(), CoreError> {
    if bytes.len() as u64 > MAX_REGISTRY_BYTES {
        return Err(invalid("Profil kaydı boyut sınırını aşıyor."));
    }
    Ok(())
}

fn decode(bytes: &[u8]) -> Result<Snapshot, CoreError> {
    check_size(bytes)?;
    let (snapshot, remaining) =
        postcard::take_from_bytes(bytes).map_err(|error| CoreError::Store(error.to_string()))?;
    if !remaining.is_empty() {
        return Err(invalid("Profil kaydının sonunda beklenmeyen veri var."));
    }
    Ok(snapshot)
}
