//! Offline transport of a verified P2P journal, including its proofs.
//! Keep every signed page's original order, storing each ciphertext only once.
use super::*;
use ng_core::backup::{check_dest_dir_untouched, ArchivedRecord, ColdBackupArchiveV2};
use ng_core::member_profiles::ProfileRegistry;
use ng_crypto::{unwrap_epoch_keys_for_member, HybridKemKeypair, RecoveryKit};
use std::{collections::HashSet, fs};

impl P2pClient {
    pub async fn export_cold_backup_v2(&self, p: &Path, out: &Path) -> P2pResult<()> {
        let _guard = self.writes.lock().await;
        let s = self.refresh(p, None).await?;
        let store = self.node.store();
        let id = s.repo_id;
        let stream = self.stream();
        if store.quarantined(id, stream).await? {
            return Err(P2pError::Quarantined);
        }
        enforce_strict_mode(
            &s.current_policy()?,
            self.gate.as_ref(),
            ApprovalAction::CreateBackup {
                repo_name: s.repo_name,
                label: None,
            },
        )
        .await?;
        let mut data = ColdBackupArchiveV2 {
            version: 2,
            repo_id: id,
            epochs: s.epochs,
            exporter: stream.author_pubkey_hash,
            device_id: stream.device_id,
            journal: vec![],
            chunks: BTreeMap::new(),
        };
        let count = store.count(id).await?;
        for i in 0..count {
            let record = store.record(id, i).await?;
            let entry = match record {
                Record::Epoch(e) => {
                    if data.epochs.get(e.epoch as usize) != Some(&e) {
                        return Err(invalid("membership changed during backup"));
                    }
                    ArchivedRecord::Epoch(e.epoch)
                }
                Record::Blobs(mut page) => {
                    let mut hashes = vec![];
                    for c in page.chunks.drain(..) {
                        let hash = ciphertext_hash(&c);
                        hashes.push(hash);
                        data.chunks.entry(hash).or_insert(c);
                    }
                    ArchivedRecord::BlobPage {
                        header: postcard::to_stdvec(&page)?,
                        hashes,
                    }
                }
                other => ArchivedRecord::Control(postcard::to_stdvec(&other)?),
            };
            data.journal.push(entry);
        }
        if store.count(id).await? != count {
            return Err(invalid("journal changed during backup"));
        }
        let latest = data.epochs.last().ok_or(P2pError::NotFound)?;
        let (_, key, _, _) = unwrap_epoch_keys_for_member(latest, &self.device.kem)?;
        let registry = ProfileRegistry::new(self.local.base_dir(), &data.epochs)?;
        registry.merge_restored_snapshot(p)?;
        if let Some(snapshot) = registry.seal_snapshot(&key)? {
            data.journal.push(ArchivedRecord::Profiles(snapshot));
        }
        data.write(out, &self.device.signing)?;
        Ok(())
    }

    pub async fn restore_cold_backup_v2(&self, archive: &Path, dest: &Path) -> P2pResult<Uuid> {
        let _guard = self.writes.lock().await;
        let data = ColdBackupArchiveV2::read(archive)?;
        restore(
            data,
            dest,
            &self.local,
            self.node.store(),
            &self.device.kem,
            self.gate.as_ref(),
        )
        .await
    }
}

/// Recover into a fresh profile without opening an endpoint or installing
/// the recovered root key into the operating system's credential vault.
pub async fn restore_cold_backup_v2_with_kit(
    archive: &Path,
    dest: &Path,
    state_dir: &Path,
    kit: &[u8],
    passphrase: &str,
    gate: &dyn HumanApprovalGate,
) -> P2pResult<Uuid> {
    let data = ColdBackupArchiveV2::read(archive)?;
    check_dest_dir_untouched(dest)?;
    let root = RecoveryKit::open(kit, passphrase)?;
    if data
        .epochs
        .last()
        .and_then(|e| e.member_role(&root.pubkey_hash()))
        .is_none()
    {
        return Err(P2pError::Denied);
    }
    let store = P2pRepoStore::open(state_dir, PinningPolicy::for_v2_restore()).await?;
    let result = restore(
        data,
        dest,
        &LocalStore::new(state_dir),
        &store,
        &root.recovery_kem,
        gate,
    )
    .await;
    store.close().await;
    result
}

fn unpack(
    entry: ArchivedRecord,
    data: &ColdBackupArchiveV2,
    used: &mut HashSet<Hash>,
) -> P2pResult<Record> {
    let r = match entry {
        ArchivedRecord::Epoch(n) => Record::Epoch(
            data.epochs
                .get(n as usize)
                .filter(|e| e.epoch == n)
                .ok_or_else(|| invalid("bad epoch reference"))?
                .clone(),
        ),
        ArchivedRecord::Control(bytes) => {
            let (record, rest) = postcard::take_from_bytes::<Record>(&bytes)?;
            if !rest.is_empty() || matches!(record, Record::Epoch(_) | Record::Blobs(_)) {
                return Err(invalid("invalid control record"));
            }
            record
        }
        ArchivedRecord::BlobPage { header, hashes } => {
            let (mut page, rest) = postcard::take_from_bytes::<SignedBlobBatch>(&header)?;
            if !rest.is_empty() || !page.chunks.is_empty() || hashes.len() > MAX_BLOBS_PER_PAGE {
                return Err(invalid("invalid page header"));
            }
            for hash in hashes {
                let c = data
                    .chunks
                    .get(&hash)
                    .ok_or_else(|| invalid("missing ciphertext"))?;
                if ciphertext_hash(c) != hash {
                    return Err(invalid("wrong ciphertext hash"));
                }
                used.insert(hash);
                page.chunks.push(c.clone());
            }
            Record::Blobs(page)
        }
        ArchivedRecord::Profiles(_) => {
            return Err(invalid("unexpected profile attachment position"))
        }
    };
    if r.repo_id() != data.repo_id {
        return Err(invalid("mixed repository archive"));
    }
    Ok(r)
}

async fn restore(
    mut data: ColdBackupArchiveV2,
    dest: &Path,
    local: &LocalStore,
    store: &P2pRepoStore,
    kem: &HybridKemKeypair,
    gate: &dyn HumanApprovalGate,
) -> P2pResult<Uuid> {
    let id = data.repo_id;
    let empty = check_dest_dir_untouched(dest)?;
    let (vcs, social) = unwrap_all_epoch_keys_for_kem(&data.epochs, kem)?;
    let latest = data.epochs.last().ok_or(P2pError::NotFound)?;
    let snapshot = if matches!(data.journal.last(), Some(ArchivedRecord::Profiles(_))) {
        let Some(ArchivedRecord::Profiles(snapshot)) = data.journal.pop() else {
            return Err(invalid("invalid profile attachment"));
        };
        let key = social.get(&latest.epoch).ok_or(P2pError::Denied)?;
        Some(ProfileRegistry::new(local.base_dir(), &data.epochs)?.open_snapshot(&snapshot, key)?)
    } else {
        None
    };
    enforce_strict_mode(
        &latest.policy,
        gate,
        ApprovalAction::RestoreBackup {
            repo_name: id.to_string(),
        },
    )
    .await?;
    let tmp = tempfile::tempdir()?;
    let staged = P2pRepoStore::open(
        tmp.path(),
        PinningPolicy::Allowlist([(id, Some(epoch_bundle_hash(&data.epochs[0])))].into()),
    )
    .await?;
    let result = async {
        let mut used = HashSet::new();
        for (i, entry) in std::mem::take(&mut data.journal).into_iter().enumerate() {
            let r = unpack(entry, &data, &mut used)?;
            if let Record::Social(item) = &r {
                let e = &item.event;
                let author = data
                    .epochs
                    .get(e.epoch as usize)
                    .ok_or(P2pError::NotFound)?;
                verify_and_decrypt_event(
                    e,
                    &social,
                    writer_key(author, item.stream())?,
                    e.prev_event_hash,
                )?;
            }
            staged.ingest_history(r).await?;
            if staged.count(id).await? != i as u64 + 1 {
                return Err(invalid("duplicate journal record"));
            }
        }
        if used.len() != data.chunks.len() || staged.epochs(id).await? != data.epochs {
            return Err(invalid("incomplete journal"));
        }
        if staged
            .quarantined(
                id,
                StreamId {
                    author_pubkey_hash: data.exporter,
                    device_id: data.device_id,
                },
            )
            .await?
        {
            return Err(P2pError::Quarantined);
        }
        let mut state = LocalRepoState::new(id, id.to_string(), data.epochs);
        state.sync_mode = RepoSyncMode::P2p;
        let parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        fs::create_dir_all(parent)?;
        let work = tempfile::tempdir_in(parent)?;
        let refs = P2pClient::import_records(&staged, work.path(), &mut state, &vcs).await?;
        checkout_admin(work.path(), &state, &refs)?;
        save_repo_state(work.path(), &state)?;
        if let Some(snapshot) = snapshot.as_deref() {
            ProfileRegistry::new(local.base_dir(), &state.epochs)?
                .stage_restored_snapshot(work.path(), snapshot)?;
        }
        let pending = store.stage_restore(&staged, id).await?;
        if empty {
            if let Err(e) = fs::remove_dir(dest) {
                pending.rollback().await;
                return Err(e.into());
            }
        }
        if let Err(e) = fs::rename(work.path(), dest) {
            if empty {
                let _ = fs::create_dir(dest);
            }
            pending.rollback().await;
            return Err(e.into());
        }
        if let Err(e) = pending.commit().await {
            let _ = fs::remove_dir_all(dest);
            if empty {
                let _ = fs::create_dir(dest);
            }
            return Err(e);
        }
        local.register_repo(RepoRegistryEntry {
            repo_id: id,
            repo_name: state.repo_name,
            local_path: dest.to_owned(),
            sync_mode: RepoSyncMode::P2p,
        })?;
        Ok(id)
    }
    .await;
    staged.close().await;
    result
}
