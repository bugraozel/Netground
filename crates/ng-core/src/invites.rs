//! Verified project invite grant ledger and audit log projected from the encrypted feed.

use std::collections::{BTreeMap, BTreeSet};

use ng_crypto::{
    check_invite_grant_usable, verify_invite_grant, verify_invite_revocation, EpochBundle,
    InviteRevocation, Role, SignedInviteGrant,
};
use ng_social::{InviteCarryRecord, InviteLedgerChange, SocialEventKind};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{CoreError, DecryptedFeedItem};

/// Current lifecycle state of a verified [`SignedInviteGrant`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteStatus {
    Active,
    Expired,
    Revoked,
    Exhausted,
}

/// Event kind recorded in the projected invite audit trail.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InviteAuditAction {
    Issued,
    Accepted,
    Revoked,
}

/// Verified state of a single invite grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteRecord {
    pub grant: SignedInviteGrant,
    pub admitted_members: Vec<[u8; 32]>,
    pub revocation: Option<InviteRevocation>,
}

impl InviteRecord {
    pub fn used_count(&self) -> u32 {
        u32::try_from(self.admitted_members.len()).unwrap_or(u32::MAX)
    }

    pub fn status(&self, now_unix: i64) -> InviteStatus {
        if self.revocation.is_some() {
            InviteStatus::Revoked
        } else if self.used_count() >= self.grant.max_uses {
            InviteStatus::Exhausted
        } else if now_unix >= self.grant.expires_at_unix {
            InviteStatus::Expired
        } else {
            InviteStatus::Active
        }
    }
}

/// Chronological verified invite audit record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteAuditEntry {
    pub seq: u64,
    pub epoch: u64,
    pub timestamp_unix: i64,
    pub invite_id: Uuid,
    pub action: InviteAuditAction,
    pub actor_pubkey_hash: [u8; 32],
    pub target_pubkey_hash: Option<[u8; 32]>,
    pub detail: String,
}

/// Deterministically reconstructed invite grant ledger from verified epoch bundles and feed items.
#[derive(Clone, Debug, Default)]
pub struct InviteLedger {
    records: BTreeMap<Uuid, InviteRecord>,
    audit: Vec<InviteAuditEntry>,
}

fn find_epoch(epochs: &[EpochBundle], target: u64) -> Option<&EpochBundle> {
    epochs.iter().find(|e| e.epoch == target)
}

fn author_is_admin(epochs: &[EpochBundle], epoch_num: u64, author: &[u8; 32]) -> bool {
    find_epoch(epochs, epoch_num)
        .and_then(|e| e.member_role(author))
        .is_some_and(|role| role == Role::Admin)
}

fn verify_grant_in_repo(repo_id: Uuid, epochs: &[EpochBundle], grant: &SignedInviteGrant) -> bool {
    grant.repo_id == repo_id
        && find_epoch(epochs, grant.epoch_issued)
            .is_some_and(|ep| verify_invite_grant(grant, ep).is_ok())
}

fn verify_revocation_in_repo(
    repo_id: Uuid,
    epochs: &[EpochBundle],
    rev: &InviteRevocation,
) -> bool {
    rev.repo_id == repo_id
        && find_epoch(epochs, rev.epoch).is_some_and(|ep| verify_invite_revocation(rev, ep).is_ok())
}

impl InviteLedger {
    /// Project verified invite grants and audit history from the decrypted team feed.
    ///
    /// Invalid, forged, non-admin, or mismatched-repo records are ignored fail-closed.
    pub fn from_feed(repo_id: Uuid, epochs: &[EpochBundle], items: &[DecryptedFeedItem]) -> Self {
        let mut ordered: Vec<&DecryptedFeedItem> = items
            .iter()
            .filter(|item| matches!(item.payload.kind, SocialEventKind::InviteLifecycle { .. }))
            .collect();
        ordered.sort_by_key(|item| (item.epoch, item.seq, item.event_hash));

        let mut ledger = Self::default();
        for item in ordered {
            if !author_is_admin(epochs, item.epoch, &item.author_pubkey_hash) {
                continue;
            }
            let SocialEventKind::InviteLifecycle { change } = &item.payload.kind else {
                continue;
            };
            match change {
                InviteLedgerChange::Carry { records } => {
                    for carried in records {
                        if !verify_grant_in_repo(repo_id, epochs, &carried.grant) {
                            continue;
                        }
                        if let Some(rev) = &carried.revocation {
                            if rev.invite_id != carried.grant.invite_id
                                || !verify_revocation_in_repo(repo_id, epochs, rev)
                            {
                                continue;
                            }
                        }
                        let entry = ledger
                            .records
                            .entry(carried.grant.invite_id)
                            .or_insert_with(|| {
                                let mut unique = BTreeSet::new();
                                let mut admitted = Vec::new();
                                for member in &carried.admitted_members {
                                    if admitted.len() >= carried.grant.max_uses as usize {
                                        break;
                                    }
                                    if unique.insert(*member) {
                                        admitted.push(*member);
                                    }
                                }
                                InviteRecord {
                                    grant: carried.grant.clone(),
                                    admitted_members: admitted,
                                    revocation: carried.revocation.clone(),
                                }
                            });
                        // Merge any previously admitted members carried in a newer snapshot safely.
                        let max_uses = entry.grant.max_uses as usize;
                        for member in &carried.admitted_members {
                            if entry.admitted_members.len() >= max_uses {
                                break;
                            }
                            if !entry.admitted_members.contains(member) {
                                entry.admitted_members.push(*member);
                            }
                        }
                        if entry.revocation.is_none() {
                            if let Some(rev) = &carried.revocation {
                                if rev.invite_id == entry.grant.invite_id
                                    && verify_revocation_in_repo(repo_id, epochs, rev)
                                {
                                    entry.revocation = Some(rev.clone());
                                }
                            }
                        }
                    }
                }
                InviteLedgerChange::Issue { grant } => {
                    if !verify_grant_in_repo(repo_id, epochs, grant) {
                        continue;
                    }
                    if ledger.records.contains_key(&grant.invite_id) {
                        continue;
                    }
                    ledger.records.insert(
                        grant.invite_id,
                        InviteRecord {
                            grant: grant.clone(),
                            admitted_members: Vec::new(),
                            revocation: None,
                        },
                    );
                    ledger.audit.push(InviteAuditEntry {
                        seq: item.seq,
                        epoch: item.epoch,
                        timestamp_unix: grant.created_at_unix,
                        invite_id: grant.invite_id,
                        action: InviteAuditAction::Issued,
                        actor_pubkey_hash: grant.issuer_pubkey_hash,
                        target_pubkey_hash: grant.audience_pubkey_hash,
                        detail: grant.note.clone(),
                    });
                }
                InviteLedgerChange::Revoke { revocation } => {
                    if !verify_revocation_in_repo(repo_id, epochs, revocation) {
                        continue;
                    }
                    let Some(record) = ledger.records.get_mut(&revocation.invite_id) else {
                        continue;
                    };
                    if record.revocation.is_some() {
                        continue;
                    }
                    record.revocation = Some(revocation.clone());
                    let detail = match revocation.reason {
                        ng_crypto::InviteRevocationReason::Manual => "manual",
                        ng_crypto::InviteRevocationReason::Leaked => "leaked",
                        ng_crypto::InviteRevocationReason::Superseded => "superseded",
                        ng_crypto::InviteRevocationReason::MemberRemoved => "member_removed",
                    }
                    .to_owned();
                    ledger.audit.push(InviteAuditEntry {
                        seq: item.seq,
                        epoch: item.epoch,
                        timestamp_unix: revocation.revoked_at_unix,
                        invite_id: revocation.invite_id,
                        action: InviteAuditAction::Revoked,
                        actor_pubkey_hash: revocation.issuer_pubkey_hash,
                        target_pubkey_hash: None,
                        detail,
                    });
                }
                InviteLedgerChange::Consume {
                    invite_id,
                    admitted_pubkey_hash,
                    admitted_epoch,
                    consumed_at_unix,
                } => {
                    let Some(record) = ledger.records.get_mut(invite_id) else {
                        continue;
                    };
                    if record.revocation.is_some()
                        || *consumed_at_unix >= record.grant.expires_at_unix
                        || record.admitted_members.contains(admitted_pubkey_hash)
                        || record.used_count() >= record.grant.max_uses
                    {
                        continue;
                    }
                    if record
                        .grant
                        .audience_pubkey_hash
                        .is_some_and(|aud| aud != *admitted_pubkey_hash)
                    {
                        continue;
                    }
                    record.admitted_members.push(*admitted_pubkey_hash);
                    ledger.audit.push(InviteAuditEntry {
                        seq: item.seq,
                        epoch: *admitted_epoch,
                        timestamp_unix: *consumed_at_unix,
                        invite_id: *invite_id,
                        action: InviteAuditAction::Accepted,
                        actor_pubkey_hash: item.author_pubkey_hash,
                        target_pubkey_hash: Some(*admitted_pubkey_hash),
                        detail: format!("epoch {}", admitted_epoch),
                    });
                }
            }
        }
        ledger
    }

    /// Return all verified invite grant records ordered by creation time (newest first).
    pub fn records(&self) -> Vec<&InviteRecord> {
        let mut list: Vec<&InviteRecord> = self.records.values().collect();
        list.sort_by_key(|r| {
            (
                std::cmp::Reverse(r.grant.created_at_unix),
                r.grant.invite_id,
            )
        });
        list
    }

    /// Look up one verified invite grant record by `invite_id`.
    pub fn get(&self, invite_id: Uuid) -> Option<&InviteRecord> {
        self.records.get(&invite_id)
    }

    /// Chronological verified invite audit entries.
    pub fn audit(&self) -> &[InviteAuditEntry] {
        &self.audit
    }

    /// Export carry records so `FromJoin` admissions preserve active/revoked invite state.
    pub fn carry_records(&self) -> Vec<InviteCarryRecord> {
        self.records
            .values()
            .map(|r| InviteCarryRecord {
                grant: r.grant.clone(),
                admitted_members: r.admitted_members.clone(),
                revocation: r.revocation.clone(),
            })
            .collect()
    }

    /// Fail-closed validation before admitting `candidate_pubkey_hash` using `invite_id`.
    pub fn validate_admission(
        &self,
        invite_id: Uuid,
        candidate_pubkey_hash: [u8; 32],
        now_unix: i64,
    ) -> Result<&SignedInviteGrant, CoreError> {
        let record = self
            .records
            .get(&invite_id)
            .ok_or_else(|| CoreError::InvalidArgument("invite grant not found".into()))?;
        if record.admitted_members.contains(&candidate_pubkey_hash) {
            return Err(CoreError::InvalidArgument(
                "invite grant was already used by this identity".into(),
            ));
        }
        check_invite_grant_usable(
            &record.grant,
            candidate_pubkey_hash,
            now_unix,
            record.used_count(),
            record.revocation.is_some(),
        )?;
        Ok(&record.grant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ng_crypto::{
        create_initial_epoch, create_invite_grant, create_invite_revocation, rotate_epoch,
        DeviceIdentity, InviteRevocationReason, MemberEntry, RepoPolicy, UserRootIdentity,
    };
    use ng_social::SocialEventPayload;

    fn item(
        seq: u64,
        epoch: u64,
        author: [u8; 32],
        change: InviteLedgerChange,
    ) -> DecryptedFeedItem {
        let mut hash = [0u8; 32];
        hash[..8].copy_from_slice(&seq.to_be_bytes());
        DecryptedFeedItem {
            seq,
            epoch,
            event_hash: hash,
            author_pubkey_hash: author,
            payload: SocialEventPayload {
                author_display_hint: String::new(),
                created_at_unix: 1_700_000_000 + seq as i64,
                kind: SocialEventKind::InviteLifecycle { change },
            },
        }
    }

    #[test]
    fn ledger_projects_issue_consume_revoke_carry_and_rejects_forgery() {
        let admin = UserRootIdentity::generate();
        let admin_dev = DeviceIdentity::generate();
        let member = UserRootIdentity::generate();
        let member_dev = DeviceIdentity::generate();
        let alice = UserRootIdentity::generate();
        let outsider = UserRootIdentity::generate();
        let repo_id = Uuid::new_v4();

        let (e0, vcs0, soc0) =
            create_initial_epoch(repo_id, &admin, &admin_dev, RepoPolicy::default()).unwrap();
        let (e1, _, _) = rotate_epoch(
            &e0,
            &[vcs0],
            &[soc0],
            vec![
                MemberEntry::from_identities(&admin, &admin_dev, Role::Admin),
                MemberEntry::from_identities(&member, &member_dev, Role::Member),
            ],
            RepoPolicy::default(),
            &admin.signing,
            admin.pubkey_hash(),
            &[],
        )
        .unwrap();
        let epochs = vec![e0.clone(), e1.clone()];

        let now = 1_700_000_000;
        let bound = create_invite_grant(
            &e1,
            Role::Member,
            Some(alice.pubkey_hash()),
            now,
            now + 600,
            1,
            "For Alice".into(),
            &admin_dev.signing,
            admin.pubkey_hash(),
        )
        .unwrap();
        let open = create_invite_grant(
            &e1,
            Role::ReadOnly,
            None,
            now,
            now + 600,
            2,
            "For team".into(),
            &admin.signing,
            admin.pubkey_hash(),
        )
        .unwrap();
        let rev = create_invite_revocation(
            &e1,
            open.invite_id,
            now + 20,
            InviteRevocationReason::Leaked,
            &admin_dev.signing,
            admin.pubkey_hash(),
        )
        .unwrap();

        let mut forged = bound.clone();
        forged.invite_id = Uuid::new_v4();

        let feed = vec![
            // Non-admin author ignored even if carrying a valid grant.
            item(
                1,
                1,
                member.pubkey_hash(),
                InviteLedgerChange::Issue {
                    grant: open.clone(),
                },
            ),
            // Forged signature ignored.
            item(
                2,
                1,
                admin.pubkey_hash(),
                InviteLedgerChange::Issue { grant: forged },
            ),
            item(
                3,
                1,
                admin.pubkey_hash(),
                InviteLedgerChange::Issue {
                    grant: bound.clone(),
                },
            ),
            item(
                4,
                1,
                admin.pubkey_hash(),
                InviteLedgerChange::Issue {
                    grant: open.clone(),
                },
            ),
            // Wrong audience consume ignored.
            item(
                5,
                1,
                admin.pubkey_hash(),
                InviteLedgerChange::Consume {
                    invite_id: bound.invite_id,
                    admitted_pubkey_hash: outsider.pubkey_hash(),
                    admitted_epoch: 2,
                    consumed_at_unix: now + 5,
                },
            ),
            // Valid consume.
            item(
                6,
                1,
                admin.pubkey_hash(),
                InviteLedgerChange::Consume {
                    invite_id: bound.invite_id,
                    admitted_pubkey_hash: alice.pubkey_hash(),
                    admitted_epoch: 2,
                    consumed_at_unix: now + 10,
                },
            ),
            // Revocation.
            item(
                7,
                1,
                admin.pubkey_hash(),
                InviteLedgerChange::Revoke { revocation: rev },
            ),
        ];

        let ledger = InviteLedger::from_feed(repo_id, &epochs, &feed);
        assert_eq!(ledger.records().len(), 2);
        assert_eq!(
            ledger.get(bound.invite_id).unwrap().status(now + 15),
            InviteStatus::Exhausted
        );
        assert_eq!(
            ledger.get(open.invite_id).unwrap().status(now + 15),
            InviteStatus::Revoked
        );
        assert!(ledger
            .validate_admission(bound.invite_id, alice.pubkey_hash(), now + 15)
            .is_err());
        assert!(ledger
            .validate_admission(open.invite_id, outsider.pubkey_hash(), now + 15)
            .is_err());
        assert_eq!(ledger.audit().len(), 4);

        // Carried baseline survives FromJoin without losing status.
        let carried = ledger.carry_records();
        let rebuilt = InviteLedger::from_feed(
            repo_id,
            &epochs,
            &[item(
                8,
                1,
                admin.pubkey_hash(),
                InviteLedgerChange::Carry { records: carried },
            )],
        );
        assert_eq!(
            rebuilt.get(bound.invite_id).unwrap().status(now + 15),
            InviteStatus::Exhausted
        );
        assert_eq!(
            rebuilt.get(open.invite_id).unwrap().status(now + 15),
            InviteStatus::Revoked
        );
    }
}
