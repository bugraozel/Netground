//! A member can sign their own request offline, including with a read-only role.
//! Only an active administrator can finalize it via normal membership rotation.
use super::*;

const DOMAIN: &str = "netground/project-leave/v1";
const PREFIX: &str = "ngleave1:";

fn invalid() -> DesktopBackendError {
    DesktopBackendError::InvalidArgument("invalid_leave_request".into())
}

fn message(epoch: &EpochBundle, target: &[u8; 32]) -> Vec<u8> {
    let mut bytes = epoch.repo_id.as_bytes().to_vec();
    bytes.extend(epoch.transition_hash());
    bytes.extend(target);
    bytes
}

impl DesktopBackend {
    pub fn leave_request(&self, id: Uuid, expected: u64) -> Result<String, DesktopBackendError> {
        let state = load_repo_state(&self.resolve_repo_path(id)?)?;
        let epoch = state.current_epoch()?;
        let target = self
            .vault
            .load_root_public()?
            .ok_or_else(invalid)?
            .pubkey_hash();
        let device = self.vault.load_device_identity()?.ok_or_else(invalid)?;
        if epoch.epoch != expected
            || epoch.repo_id != id
            || !epoch.members.iter().any(|m| {
                m.user_pubkey_hash == target
                    && m.devices.iter().any(|d| {
                        d.device_id == device.device_id
                            && &d.signing_vk == device.signing.verifying_key()
                    })
            })
            || !epoch
                .members
                .iter()
                .any(|m| m.role == Role::Admin && m.user_pubkey_hash != target)
        {
            return Err(invalid());
        }
        let sig = device.signing.sign(DOMAIN, &message(epoch, &target));
        let bytes = postcard::to_allocvec(&sig).map_err(|_| invalid())?;
        Ok(format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(bytes)))
    }

    pub async fn accept_leave(
        &self,
        id: Uuid,
        target: &str,
        request: &str,
    ) -> Result<u64, DesktopBackendError> {
        let _guard = self.channel_write.lock().await;
        let target = parse_hex_32(target)?;
        let path = self.resolve_repo_path(id)?;
        let state = load_repo_state(&path)?;
        let epoch = state.current_epoch()?;
        let admin = self
            .vault
            .load_root_public()?
            .ok_or_else(invalid)?
            .pubkey_hash();
        if epoch.repo_id != id
            || target == admin
            || epoch.member_role(&admin) != Some(Role::Admin)
            || request.len() > 8192
        {
            return Err(invalid());
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(request.trim().strip_prefix(PREFIX).ok_or_else(invalid)?)
            .map_err(|_| invalid())?;
        let (sig, rest) = postcard::take_from_bytes::<ng_crypto::HybridSignature>(&bytes)
            .map_err(|_| invalid())?;
        let msg = message(epoch, &target);
        if !rest.is_empty()
            || !epoch.members.iter().any(|m| {
                m.user_pubkey_hash == target
                    && m.devices
                        .iter()
                        .any(|d| d.signing_vk.verify(DOMAIN, &msg, &sig).is_ok())
            })
        {
            return Err(invalid());
        }
        let expected = epoch.transition_hash();
        let next_epoch = if is_p2p(&path)? {
            self.fetch_repo(id).await?;
            self.p2p_client()
                .await?
                .revoke_at_transition(&path, target, expected)
                .await?
        } else {
            self.build_authenticated_client()
                .await?
                .revoke_at_transition(&path, target, expected)
                .await?
        };
        self.rotate_private_channels_after_removal(&path, target)
            .await?;
        Ok(next_epoch)
    }
}
