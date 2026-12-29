//! Signed, expirable, revocable invite grants and encrypted invite audit trail.

use super::*;
use ng_core::invites::{InviteAuditAction, InviteLedger, InviteStatus};
use ng_crypto::{
    create_invite_grant, create_invite_revocation, InviteRevocationReason, SignedInviteGrant,
};
use ng_social::{InviteCarryRecord, InviteLedgerChange};

const GRANT_CODE_PREFIX: &str = "nginv1:";
const MAX_TTL_HOURS: u32 = 30 * 24;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteGrantView {
    pub invite_id: Uuid,
    pub grant_code: String,
    pub role: Role,
    pub audience_pubkey_hash: Option<String>,
    pub created_at_unix: i64,
    pub expires_at_unix: i64,
    pub max_uses: u32,
    pub used_count: u32,
    pub note: String,
    pub status: InviteStatus,
    pub issuer_pubkey_hash: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteAuditView {
    pub seq: u64,
    pub epoch: u64,
    pub timestamp_unix: i64,
    pub invite_id: Uuid,
    pub action: InviteAuditAction,
    pub actor_pubkey_hash: String,
    pub target_pubkey_hash: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteOverviewView {
    pub is_admin: bool,
    pub grants: Vec<InviteGrantView>,
    pub audit: Vec<InviteAuditView>,
}

fn encode_grant_code(grant: &SignedInviteGrant) -> Result<String, DesktopBackendError> {
    let bytes = postcard::to_stdvec(grant)
        .map_err(|e| DesktopBackendError::InvalidArgument(e.to_string()))?;
    Ok(format!(
        "{GRANT_CODE_PREFIX}{}",
        URL_SAFE_NO_PAD.encode(bytes)
    ))
}

fn parse_revocation_reason(raw: &str) -> Result<InviteRevocationReason, DesktopBackendError> {
    match raw.trim() {
        "" | "manual" => Ok(InviteRevocationReason::Manual),
        "leaked" => Ok(InviteRevocationReason::Leaked),
        "superseded" => Ok(InviteRevocationReason::Superseded),
        "member_removed" => Ok(InviteRevocationReason::MemberRemoved),
        _ => Err(DesktopBackendError::InvalidArgument(
            "Geçersiz iptal nedeni.".into(),
        )),
    }
}

fn now_unix() -> i64 {
    chrono::Utc::now().timestamp()
}

fn require_admin_signer<'a>(
    state: &'a LocalRepoState,
    me: [u8; 32],
    device: &ng_crypto::DeviceIdentity,
) -> Result<([u8; 32], &'a EpochBundle), DesktopBackendError> {
    let epoch = state.current_epoch()?;
    let member = epoch
        .members
        .iter()
        .find(|m| m.user_pubkey_hash == me && m.role == Role::Admin)
        .ok_or_else(|| {
            DesktopBackendError::InvalidArgument(
                "Bu işlem için proje yöneticisi yetkisi gerekir.".into(),
            )
        })?;
    if !member
        .devices
        .iter()
        .any(|d| d.device_id == device.device_id && &d.signing_vk == device.signing.verifying_key())
    {
        return Err(DesktopBackendError::InvalidArgument(
            "Bu cihaz yönetici anahtarıyla kayıtlı değil.".into(),
        ));
    }
    Ok((me, epoch))
}

impl DesktopBackend {
    pub(super) async fn publish_invite_change(
        &self,
        path: &Path,
        change: InviteLedgerChange,
    ) -> Result<u64, DesktopBackendError> {
        if is_p2p(path)? {
            self.send_p2p_event(path, SocialEventKind::InviteLifecycle { change })
                .await
        } else {
            Ok(self
                .build_authenticated_client()
                .await?
                .publish_invite_lifecycle(path, change)
                .await?)
        }
    }

    pub(super) async fn carry_invite_ledger_if_needed(
        &self,
        path: &Path,
        policy: SocialHistoryPolicy,
        records: Vec<InviteCarryRecord>,
    ) -> Result<(), DesktopBackendError> {
        if policy == SocialHistoryPolicy::FromJoin && !records.is_empty() {
            self.publish_invite_change(path, InviteLedgerChange::Carry { records })
                .await?;
        }
        Ok(())
    }

    /// Create and sign an expirable, optionally audience-bound invite grant.
    pub async fn create_invite_grant(
        &self,
        repo_id: Uuid,
        role: Role,
        ttl_hours: u32,
        max_uses: u32,
        audience_invite_json: Option<&str>,
        note: Option<&str>,
    ) -> Result<InviteGrantView, DesktopBackendError> {
        if !(1..=MAX_TTL_HOURS).contains(&ttl_hours) {
            return Err(DesktopBackendError::InvalidArgument(
                "Davet süresi 1 saat ile 30 gün arasında olmalı.".into(),
            ));
        }
        if !(1..=ng_crypto::MAX_INVITE_USES).contains(&max_uses) {
            return Err(DesktopBackendError::InvalidArgument(
                "Kullanım hakkı 1 ile 100 arasında olmalı.".into(),
            ));
        }
        let audience_pubkey_hash = match audience_invite_json
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(raw) => {
                let bundle: MemberInviteBundle = serde_json::from_str(raw)?;
                Some(bundle.pubkey_hash())
            }
            None => None,
        };
        let _lock = self.channel_write.lock().await;
        let path = self.resolve_repo_path(repo_id)?;
        // Refresh feed/epochs first so epoch_issued is current.
        let _ = self.feed_for_path(&path).await?;
        let state = load_repo_state(&path)?;
        let me = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        let device = self
            .vault
            .load_device_identity()?
            .ok_or(CoreError::IdentityNotInitialized)?;
        let (admin_hash, epoch) = require_admin_signer(&state, me, &device)?;
        let created = now_unix();
        let expires = created
            .checked_add(i64::from(ttl_hours) * 3600)
            .ok_or_else(|| DesktopBackendError::InvalidArgument("Geçersiz davet süresi.".into()))?;
        let grant = create_invite_grant(
            epoch,
            role,
            audience_pubkey_hash,
            created,
            expires,
            max_uses,
            note.unwrap_or_default().to_owned(),
            &device.signing,
            admin_hash,
        )?;
        self.publish_invite_change(
            &path,
            InviteLedgerChange::Issue {
                grant: grant.clone(),
            },
        )
        .await?;
        Ok(InviteGrantView {
            invite_id: grant.invite_id,
            grant_code: encode_grant_code(&grant)?,
            role: grant.role,
            audience_pubkey_hash: grant.audience_pubkey_hash.as_ref().map(|h| hex_encode(h)),
            created_at_unix: grant.created_at_unix,
            expires_at_unix: grant.expires_at_unix,
            max_uses: grant.max_uses,
            used_count: 0,
            note: grant.note,
            status: InviteStatus::Active,
            issuer_pubkey_hash: hex_encode(&grant.issuer_pubkey_hash),
        })
    }

    /// List verified invite grants and chronological invite audit records for a project.
    pub async fn list_invite_grants(
        &self,
        repo_id: Uuid,
    ) -> Result<InviteOverviewView, DesktopBackendError> {
        let path = self.resolve_repo_path(repo_id)?;
        let feed = self.feed_for_path(&path).await?;
        let state = load_repo_state(&path)?;
        let me = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        let epoch = state.current_epoch()?;
        let is_admin = epoch.member_role(&me) == Some(Role::Admin);
        let ledger = InviteLedger::from_feed(repo_id, &state.epochs, &feed);
        let now = now_unix();

        let grants = ledger
            .records()
            .into_iter()
            .map(|r| {
                Ok(InviteGrantView {
                    invite_id: r.grant.invite_id,
                    grant_code: encode_grant_code(&r.grant)?,
                    role: r.grant.role,
                    audience_pubkey_hash: r
                        .grant
                        .audience_pubkey_hash
                        .as_ref()
                        .map(|h| hex_encode(h)),
                    created_at_unix: r.grant.created_at_unix,
                    expires_at_unix: r.grant.expires_at_unix,
                    max_uses: r.grant.max_uses,
                    used_count: r.used_count(),
                    note: r.grant.note.clone(),
                    status: r.status(now),
                    issuer_pubkey_hash: hex_encode(&r.grant.issuer_pubkey_hash),
                })
            })
            .collect::<Result<Vec<_>, DesktopBackendError>>()?;

        let audit = ledger
            .audit()
            .iter()
            .rev()
            .map(|e| InviteAuditView {
                seq: e.seq,
                epoch: e.epoch,
                timestamp_unix: e.timestamp_unix,
                invite_id: e.invite_id,
                action: e.action,
                actor_pubkey_hash: hex_encode(&e.actor_pubkey_hash),
                target_pubkey_hash: e.target_pubkey_hash.as_ref().map(|h| hex_encode(h)),
                detail: e.detail.clone(),
            })
            .collect();

        Ok(InviteOverviewView {
            is_admin,
            grants,
            audit,
        })
    }

    /// Sign and publish an explicit revocation for an unused or leaked invite grant.
    pub async fn revoke_invite_grant(
        &self,
        repo_id: Uuid,
        invite_id: Uuid,
        reason: &str,
    ) -> Result<u64, DesktopBackendError> {
        let parsed_reason = parse_revocation_reason(reason)?;
        let _lock = self.channel_write.lock().await;
        let path = self.resolve_repo_path(repo_id)?;
        let feed = self.feed_for_path(&path).await?;
        let state = load_repo_state(&path)?;
        let me = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        let device = self
            .vault
            .load_device_identity()?
            .ok_or(CoreError::IdentityNotInitialized)?;
        let (admin_hash, epoch) = require_admin_signer(&state, me, &device)?;
        let ledger = InviteLedger::from_feed(repo_id, &state.epochs, &feed);
        let record = ledger.get(invite_id).ok_or_else(|| {
            DesktopBackendError::InvalidArgument("Davet kaydı bulunamadı.".into())
        })?;
        if record.revocation.is_some() {
            return Err(DesktopBackendError::InvalidArgument(
                "Bu davet zaten iptal edilmiş.".into(),
            ));
        }
        let revocation = create_invite_revocation(
            epoch,
            invite_id,
            now_unix(),
            parsed_reason,
            &device.signing,
            admin_hash,
        )?;
        self.publish_invite_change(&path, InviteLedgerChange::Revoke { revocation })
            .await
    }

    /// Admit a teammate strictly after verifying an active, unexpired, unrevoked invite grant.
    pub async fn admit_member_with_invite(
        &self,
        repo_id: Uuid,
        invite_id: Uuid,
        member_invite_json: &str,
    ) -> Result<u64, DesktopBackendError> {
        let bundle: MemberInviteBundle = serde_json::from_str(member_invite_json)?;
        let path = self.resolve_repo_path(repo_id)?;
        let feed = self.feed_for_path(&path).await?;
        let state = load_repo_state(&path)?;
        let me = self
            .vault
            .load_root_public()?
            .ok_or(CoreError::IdentityNotInitialized)?
            .pubkey_hash();
        let epoch = state.current_epoch()?;
        if epoch.member_role(&me) != Some(Role::Admin) {
            return Err(DesktopBackendError::InvalidArgument(
                "Bu işlem için proje yöneticisi yetkisi gerekir.".into(),
            ));
        }
        let ledger = InviteLedger::from_feed(repo_id, &state.epochs, &feed);
        let grant = ledger.validate_admission(invite_id, bundle.pubkey_hash(), now_unix())?;
        let granted_role = grant.role;

        let new_epoch = self
            .invite_member(repo_id, member_invite_json, granted_role)
            .await?;
        let _lock = self.channel_write.lock().await;
        self.publish_invite_change(
            &path,
            InviteLedgerChange::Consume {
                invite_id,
                admitted_pubkey_hash: bundle.pubkey_hash(),
                admitted_epoch: new_epoch,
                consumed_at_unix: now_unix(),
            },
        )
        .await?;
        Ok(new_epoch)
    }
}
