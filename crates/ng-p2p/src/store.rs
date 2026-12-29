//! Append-only replication journal. Signed pages retain their original order,
//! while downloads by logical blob id select the first verified ciphertext.
use crate::*;
use ng_crypto::EpochBundle;
use ng_vcs::EncryptedBlobChunk;
use sqlx::{
    sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions},
    Row, SqlitePool,
};
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;

pub struct PeerRegistry(pub PathBuf);
impl PeerRegistry {
    pub fn load(&self) -> P2pResult<Vec<PeerTicketPayload>> {
        match std::fs::read(self.0.join("p2p_peers.json")) {
            Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
            Err(e) => Err(e.into()),
        }
    }
    pub fn save(&self, peers: &[PeerTicketPayload]) -> P2pResult<()> {
        std::fs::create_dir_all(&self.0)?;
        let tmp = self.0.join(format!("{}.tmp", Uuid::new_v4()));
        std::fs::write(&tmp, serde_json::to_vec_pretty(peers)?)?;
        std::fs::rename(tmp, self.0.join("p2p_peers.json"))?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct P2pRepoStore {
    db: SqlitePool,
    base: PathBuf,
    gate: Arc<LocalPolicyGate>,
    additional: Option<Arc<LocalPolicyGate>>,
}

fn invalid(s: &str) -> P2pError {
    P2pError::Invalid(s.into())
}
fn digest(bytes: Vec<u8>) -> P2pResult<Hash> {
    bytes.try_into().map_err(|_| invalid("invalid digest"))
}
fn metadata(bytes: &[u8]) -> P2pResult<Record> {
    Ok(postcard::from_bytes(bytes)?)
}
fn kind(r: &Record) -> &'static str {
    match r {
        Record::Epoch(_) => "epoch",
        Record::Manifest(_) => "manifest",
        Record::Social(_) => "social",
        Record::Blobs(_) => "blob",
        Record::Proof(_) => "proof",
    }
}
fn chain(r: &Record) -> (u64, Option<Hash>, Hash) {
    match r {
        Record::Manifest(m) => (
            m.manifest.seq,
            m.manifest.prev_state_hash,
            m.manifest.state_hash(),
        ),
        Record::Social(s) => (s.event.seq, s.event.prev_event_hash, s.event.event_hash()),
        Record::Epoch(e) => (e.epoch, None, epoch_bundle_hash(e)),
        _ => (0, None, [0; 32]),
    }
}
fn conflict(a: Record, b: Record) -> P2pResult<EquivocationProof> {
    Ok(match (a, b) {
        (Record::Epoch(x), Record::Epoch(y)) => EquivocationProof::EpochConflict(x, y),
        (Record::Manifest(x), Record::Manifest(y)) => EquivocationProof::ManifestConflict(x, y),
        (Record::Social(x), Record::Social(y)) => EquivocationProof::SocialConflict(x, y),
        _ => return Err(invalid("incompatible records")),
    })
}

impl P2pRepoStore {
    pub async fn open(dir: &Path, policy: PinningPolicy) -> P2pResult<Self> {
        std::fs::create_dir_all(dir)?;
        let opts = SqliteConnectOptions::new()
            .filename(dir.join("p2p.sqlite"))
            .create_if_missing(true)
            .journal_mode(SqliteJournalMode::Wal);
        let db = SqlitePoolOptions::new()
            .max_connections(4)
            .connect_with(opts)
            .await?;
        sqlx::raw_sql("CREATE TABLE IF NOT EXISTS journal(
 repo BLOB, idx INTEGER, hash BLOB, kind TEXT, stream BLOB, seq INTEGER, data BLOB, size INTEGER,
 PRIMARY KEY(repo,idx), UNIQUE(repo,hash));
 CREATE INDEX IF NOT EXISTS streams ON journal(repo,kind,stream,seq);
 CREATE TABLE IF NOT EXISTS chunks(repo BLOB,page BLOB, pos INTEGER,logical BLOB,cipher BLOB,PRIMARY KEY(repo,page,pos));
 CREATE INDEX IF NOT EXISTS logical ON chunks(repo,logical);
 CREATE TABLE IF NOT EXISTS quarantine(repo BLOB,stream BLOB,PRIMARY KEY(repo,stream));
 CREATE TABLE IF NOT EXISTS profile_packets(
 repo BLOB, author BLOB, epoch INTEGER, revision INTEGER, request INTEGER, packet BLOB,
 PRIMARY KEY(repo,author,request));").execute(&db).await?;
        Ok(Self {
            db,
            base: dir.join("p2p-blobs"),
            gate: Arc::new(LocalPolicyGate::new(policy)),
            additional: None,
        })
    }
    pub(crate) async fn profile_packet(
        &self,
        repo: Uuid,
        author: Hash,
        epoch: u64,
        after: u64,
        request: bool,
    ) -> P2pResult<Option<ng_sync::profile_sync::ProfilePacket>> {
        self.check_read(repo).await?;
        let bytes: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT packet FROM profile_packets
            WHERE repo=? AND author=? AND epoch=? AND revision>? AND request=?
            AND epoch=(SELECT MAX(seq) FROM journal WHERE repo=? AND kind='epoch')
            AND NOT EXISTS(SELECT 1 FROM quarantine WHERE repo=? AND stream=X'')",
        )
        .bind(repo.as_bytes().as_slice())
        .bind(author.as_slice())
        .bind(epoch as i64)
        .bind(i64::try_from(after).unwrap_or(i64::MAX))
        .bind(request)
        .bind(repo.as_bytes().as_slice())
        .bind(repo.as_bytes().as_slice())
        .fetch_optional(&self.db)
        .await?;
        bytes
            .map(|bytes| postcard::from_bytes(&bytes).map_err(P2pError::from))
            .transpose()
    }

    pub(crate) async fn store_profile_packet(
        &self,
        packet: &ng_sync::profile_sync::ProfilePacket,
    ) -> P2pResult<bool> {
        self.check_read(packet.repo_id).await?;
        let repo = packet.repo_id.as_bytes().as_slice();
        let mut tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
        let bytes: Option<Vec<u8>> = sqlx::query_scalar("SELECT data FROM journal
            WHERE repo=? AND kind='epoch' AND NOT EXISTS(SELECT 1 FROM quarantine WHERE repo=? AND stream=X'')
            ORDER BY seq DESC LIMIT 1")
            .bind(repo).bind(repo).fetch_optional(&mut *tx).await?;
        let Record::Epoch(epoch) = metadata(&bytes.ok_or(P2pError::Denied)?)? else {
            return Err(P2pError::Denied);
        };
        packet.verify(&epoch).map_err(|_| P2pError::Denied)?;
        let bytes = postcard::to_stdvec(packet)?;
        if bytes.len() > ng_sync::profile_sync::MAX_PROFILE_PACKET_BYTES {
            return Err(P2pError::Quota);
        }
        sqlx::query("DELETE FROM profile_packets WHERE repo=? AND epoch<?")
            .bind(repo)
            .bind(packet.epoch as i64)
            .execute(&mut *tx)
            .await?;
        let result = sqlx::query(
            "INSERT INTO profile_packets VALUES(?,?,?,?,?,?) ON CONFLICT(repo,author,request) DO UPDATE
            SET epoch=excluded.epoch, revision=excluded.revision, packet=excluded.packet
            WHERE excluded.epoch>profile_packets.epoch OR
            (excluded.epoch=profile_packets.epoch AND excluded.revision>profile_packets.revision)",
        )
        .bind(repo)
        .bind(packet.author.as_slice())
        .bind(packet.epoch as i64)
        .bind(packet.revision as i64)
        .bind(packet.is_request())
        .bind(bytes)
        .execute(&mut *tx)
        .await?;
        let changed = result.rows_affected() != 0;
        if changed {
            let first: Vec<u8> =
                sqlx::query_scalar("SELECT data FROM journal WHERE repo=? AND idx=0")
                    .bind(repo)
                    .fetch_one(&mut *tx)
                    .await?;
            let Record::Epoch(root) = metadata(&first)? else {
                return Err(P2pError::Denied);
            };
            self.check_storage_quota(&mut tx, packet.repo_id, epoch_bundle_hash(&root), 0)
                .await?;
        }
        tx.commit().await?;
        Ok(changed)
    }
    pub fn with_additional_policy(mut self, policy: PinningPolicy) -> Self {
        self.additional = Some(Arc::new(LocalPolicyGate::new(policy)));
        self
    }

    async fn check_storage_quota(
        &self,
        conn: &mut sqlx::SqliteConnection,
        repo: Uuid,
        pin: Hash,
        added: u64,
    ) -> P2pResult<()> {
        let totals = sqlx::query(
            "SELECT COUNT(DISTINCT repo), SUM(CASE WHEN repo=? THEN size END), COALESCE(SUM(size),0)
             FROM (SELECT repo,size FROM journal UNION ALL SELECT repo,length(packet) FROM profile_packets)",
        )
        .bind(repo)
        .fetch_one(conn).await?;
        for gate in std::iter::once(&self.gate).chain(self.additional.iter()) {
            gate.check(
                repo,
                pin,
                totals.try_get::<i64, _>(0)? as u64,
                totals.try_get::<Option<i64>, _>(1)?.map(|size| size as u64),
                totals.try_get::<i64, _>(2)? as u64,
                added,
            )?;
        }
        Ok(())
    }
    fn file(&self, id: Uuid, h: Hash) -> PathBuf {
        self.base
            .join(id.to_string())
            .join(format!("{}.bin", blake3::Hash::from(h).to_hex()))
    }
    pub(crate) fn check_admission(&self, r: &Record) -> P2pResult<()> {
        let id = r.repo_id();
        for gate in std::iter::once(&self.gate).chain(self.additional.iter()) {
            if let Some(pin) = gate.allowed_pin(id)? {
                if let Record::Epoch(e) = r {
                    if e.epoch == 0 && epoch_bundle_hash(e) != pin {
                        return Err(P2pError::Denied);
                    }
                }
            }
        }
        Ok(())
    }
    pub(crate) async fn check_read(&self, id: Uuid) -> P2pResult<()> {
        for gate in std::iter::once(&self.gate).chain(self.additional.iter()) {
            if let Some(pin) = gate.allowed_pin(id)? {
                let first = sqlx::query_scalar::<_, Vec<u8>>(
                    "SELECT data FROM journal WHERE repo=? AND idx=0",
                )
                .bind(id)
                .fetch_optional(&self.db)
                .await?;
                if let Some(bytes) = first {
                    if !matches!(metadata(&bytes)?,Record::Epoch(e) if epoch_bundle_hash(&e)==pin) {
                        return Err(P2pError::Denied);
                    }
                }
            }
        }
        Ok(())
    }
    pub(crate) async fn close(self) {
        self.db.close().await;
    }
    pub async fn count(&self, id: Uuid) -> P2pResult<u64> {
        Ok(
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM journal WHERE repo=?")
                .bind(id)
                .fetch_one(&self.db)
                .await? as u64,
        )
    }
    pub async fn has(&self, id: Uuid, hash: Hash) -> P2pResult<bool> {
        Ok(
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM journal WHERE repo=? AND hash=?)")
                .bind(id)
                .bind(hash.to_vec())
                .fetch_one(&self.db)
                .await?,
        )
    }
    pub async fn record_id(&self, id: Uuid, index: u64) -> P2pResult<(Hash, bool)> {
        let row = sqlx::query("SELECT hash,kind='blob' FROM journal WHERE repo=? AND idx=?")
            .bind(id)
            .bind(index as i64)
            .fetch_optional(&self.db)
            .await?
            .ok_or(P2pError::NotFound)?;
        Ok((digest(row.try_get(0)?)?, row.try_get(1)?))
    }
    async fn read_chunk(&self, id: Uuid, h: Hash) -> P2pResult<EncryptedBlobChunk> {
        let bytes = tokio::fs::read(self.file(id, h)).await?;
        let chunk = postcard::from_bytes(&bytes)?;
        if ciphertext_hash(&chunk) != h {
            return Err(invalid("damaged blob"));
        }
        Ok(chunk)
    }
    pub async fn chunk(&self, id: Uuid, logical: Hash) -> P2pResult<EncryptedBlobChunk> {
        let row = sqlx::query_scalar(
            "SELECT cipher FROM chunks WHERE repo=? AND logical=? ORDER BY rowid LIMIT 1",
        )
        .bind(id)
        .bind(logical.to_vec())
        .fetch_optional(&self.db)
        .await?
        .ok_or(P2pError::NotFound)?;
        let c = self.read_chunk(id, digest(row)?).await?;
        if c.blob_id != logical {
            return Err(invalid("blob id mismatch"));
        }
        Ok(c)
    }
    pub async fn record(&self, id: Uuid, index: u64) -> P2pResult<Record> {
        let row = sqlx::query("SELECT hash,data FROM journal WHERE repo=? AND idx=?")
            .bind(id)
            .bind(index as i64)
            .fetch_optional(&self.db)
            .await?
            .ok_or(P2pError::NotFound)?;
        let mut r = metadata(row.try_get("data")?)?;
        if let Record::Blobs(page) = &mut r {
            let hashes = sqlx::query_scalar(
                "SELECT cipher FROM chunks WHERE repo=? AND page=? ORDER BY pos",
            )
            .bind(id)
            .bind(row.try_get::<Vec<u8>, _>("hash")?)
            .fetch_all(&self.db)
            .await?;
            for h in hashes {
                page.chunks.push(self.read_chunk(id, digest(h)?).await?)
            }
        }
        if blake3::hash(&postcard::to_stdvec(&r)?)
            .as_bytes()
            .as_slice()
            != row.try_get::<&[u8], _>("hash")?
        {
            return Err(invalid("journal hash mismatch"));
        }
        Ok(r)
    }
    pub async fn epochs(&self, id: Uuid) -> P2pResult<Vec<EpochBundle>> {
        let rows = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT data FROM journal WHERE repo=? AND kind='epoch' ORDER BY seq",
        )
        .bind(id)
        .fetch_all(&self.db)
        .await?;
        decode_epochs(rows)
    }
    pub async fn social_count(&self, id: Uuid) -> P2pResult<usize> {
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM journal WHERE repo=? AND kind='social'")
                .bind(id)
                .fetch_one(&self.db)
                .await?;
        usize::try_from(count).map_err(|_| invalid("social record count overflow"))
    }

    pub async fn metadata_records(&self, id: Uuid) -> P2pResult<Vec<Record>> {
        sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT data FROM journal WHERE repo=? AND kind IN ('manifest','social') ORDER BY idx",
        )
        .bind(id)
        .fetch_all(&self.db)
        .await?
        .iter()
        .map(|d| metadata(d))
        .collect()
    }

    pub(crate) async fn blob_continuation(
        &self,
        record: &Record,
        epoch: u64,
    ) -> P2pResult<Option<Record>> {
        let Some(stream) = record.stream() else {
            return Ok(None);
        };
        let kind = "manifest";
        let entries: Vec<Vec<u8>> = sqlx::query_scalar(
            "SELECT data FROM journal WHERE repo=? AND kind=? AND stream=? ORDER BY seq DESC",
        )
        .bind(record.repo_id())
        .bind(kind)
        .bind(postcard::to_stdvec(&stream)?)
        .fetch_all(&self.db)
        .await?;
        for entry in entries {
            let candidate = metadata(&entry)?;
            if candidate.epoch() == epoch {
                return Ok(Some(candidate));
            }
            if candidate.epoch() < epoch {
                break;
            }
        }
        Ok(None)
    }
    pub async fn quarantined(&self, id: Uuid, stream: StreamId) -> P2pResult<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM quarantine WHERE repo=? AND (stream=? OR stream=X''))",
        )
        .bind(id)
        .bind(postcard::to_stdvec(&stream)?)
        .fetch_one(&self.db)
        .await?)
    }
    pub async fn push(&self, r: Record) -> P2pResult<()> {
        self.insert(r, false).await
    }
    pub(crate) async fn ingest_history(&self, r: Record) -> P2pResult<()> {
        self.insert(r, true).await
    }

    /// Backfill either an exact signed control chain or a signed blob page.
    pub(crate) async fn backfill(
        &self,
        records: Vec<Record>,
        continuation: Record,
    ) -> P2pResult<()> {
        if records.is_empty() {
            return Err(P2pError::Denied);
        }
        let mut tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
        let epochs = decode_epochs(
            sqlx::query_scalar(
                "SELECT data FROM journal WHERE repo=? AND kind='epoch' ORDER BY seq",
            )
            .bind(continuation.repo_id())
            .fetch_all(&mut *tx)
            .await?,
        )?;
        let epoch = epochs.last().ok_or(P2pError::NotFound)?;
        if continuation.epoch() != epoch.epoch {
            return Err(P2pError::StaleEpoch {
                latest_epoch: epoch.epoch,
            });
        }
        let blob = matches!(
            (records.as_slice(), &continuation),
            ([Record::Blobs(_)], Record::Manifest(_))
        );
        if records.iter().any(|record| {
            record.repo_id() != continuation.repo_id()
                || record.stream() != continuation.stream()
                || record.epoch() >= epoch.epoch
                || !blob && kind(record) != kind(&continuation)
        }) {
            return Err(P2pError::Denied);
        }
        match &continuation {
            Record::Social(s) => verify_social(s, epoch)?,
            Record::Manifest(m) => verify_manifest(m, epoch)?,
            _ => return Err(P2pError::Denied),
        }
        let mut entries = records
            .into_iter()
            .map(|record| (record, true))
            .collect::<Vec<_>>();
        if !blob {
            entries.push((continuation, false));
            for pair in entries.windows(2) {
                let (seq, _, hash) = chain(&pair[0].0);
                let (next, prev, _) = chain(&pair[1].0);
                if seq.checked_add(1) != Some(next) || prev != Some(hash) {
                    return Err(P2pError::Denied);
                }
            }
        }
        self.finish_insert(tx, entries).await
    }

    async fn insert(&self, r: Record, historical: bool) -> P2pResult<()> {
        self.check_admission(&r)?;
        let tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
        self.finish_insert(tx, vec![(r, historical)]).await
    }

    async fn finish_insert(
        &self,
        mut tx: sqlx::Transaction<'_, sqlx::Sqlite>,
        entries: Vec<(Record, bool)>,
    ) -> P2pResult<()> {
        let mut created = Vec::new();
        let result = async {
            for (record, historical) in entries {
                self.append(&mut tx, record, historical, &mut created)
                    .await?;
            }
            Ok(())
        }
        .await;
        // A detected fork commits its proof but still reports an error to the sender.
        if matches!(result, Ok(()) | Err(P2pError::Equivocation)) {
            if let Err(e) = tx.commit().await {
                cleanup_files(&created).await;
                return Err(e.into());
            }
            result
        } else {
            let _ = tx.rollback().await;
            cleanup_files(&created).await;
            result
        }
    }

    /// Stage merging an already validated archive into a held write transaction
    /// so the caller can publish the restored worktree before committing.
    /// Newly written blob files are deleted if staging or commit fails.
    pub(crate) async fn stage_restore<'a>(
        &'a self,
        staged: &Self,
        id: Uuid,
    ) -> P2pResult<PendingRestore<'a>> {
        let mut tx = self.db.begin_with("BEGIN IMMEDIATE").await?;
        let mut created = Vec::new();
        let res = async {
            let local = sqlx::query_scalar::<_, Vec<u8>>(
                "SELECT hash FROM journal WHERE repo=? ORDER BY idx",
            )
            .bind(id)
            .fetch_all(&mut *tx)
            .await?;
            let count = staged.count(id).await?;
            if local.len() as u64 > count {
                return Err(invalid("backup older than local journal"));
            }
            for i in 0..count {
                if let Some(h) = local.get(i as usize) {
                    if staged.record_id(id, i).await?.0.as_slice() != h {
                        return Err(invalid("divergent local journal"));
                    }
                } else {
                    self.append(&mut tx, staged.record(id, i).await?, true, &mut created)
                        .await?;
                }
            }
            Ok(())
        }
        .await;
        if let Err(e) = res {
            let _ = tx.rollback().await;
            cleanup_files(&created).await;
            return Err(e);
        }
        Ok(PendingRestore { tx, created })
    }

    async fn append(
        &self,
        tx: &mut sqlx::SqliteConnection,
        mut r: Record,
        historical: bool,
        created: &mut Vec<PathBuf>,
    ) -> P2pResult<()> {
        self.check_admission(&r)?;
        let id = r.repo_id();
        let rows = sqlx::query_scalar::<_, Vec<u8>>(
            "SELECT data FROM journal WHERE repo=? AND kind='epoch' ORDER BY seq",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        let epochs = decode_epochs(rows)?;
        if let Some(root) = epochs.first() {
            let root_hash = epoch_bundle_hash(root);
            for gate in std::iter::once(&self.gate).chain(self.additional.iter()) {
                if gate.allowed_pin(id)?.is_some_and(|pin| pin != root_hash) {
                    return Err(P2pError::Denied);
                }
            }
        }
        let latest = epochs.last().map(|e| e.epoch);
        let at = usize::try_from(r.epoch()).map_err(|_| invalid("epoch overflow"))?;
        let epoch = || epochs.get(at).ok_or(P2pError::NotFound);
        let live = matches!(
            r,
            Record::Blobs(_) | Record::Social(_) | Record::Manifest(_)
        );
        if live && !historical && latest.is_some_and(|n| r.epoch() < n) {
            return Err(P2pError::StaleEpoch {
                latest_epoch: latest.unwrap(),
            });
        }
        let stream = r
            .stream()
            .map(|s| postcard::to_stdvec(&s))
            .transpose()?
            .unwrap_or_default();
        let mut collision = false;
        if !matches!(r, Record::Proof(_)) {
            let blocked: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM quarantine WHERE repo=? AND (stream=? OR stream=X''))",
            )
            .bind(id)
            .bind(&stream)
            .fetch_one(&mut *tx)
            .await?;
            if blocked {
                return Err(P2pError::Quarantined);
            }
        }
        match &r {
            Record::Epoch(e) => {
                if at > epochs.len() {
                    return Err(invalid("missing previous epoch"));
                }
                verify_epoch(e, at.checked_sub(1).and_then(|n| epochs.get(n)))?;
            }
            Record::Manifest(m) => verify_manifest(m, epoch()?)?,
            Record::Social(s) => verify_social(s, epoch()?)?,
            Record::Blobs(b) => verify_blobs(b, epoch()?)?,
            Record::Proof(p) => verify_proof(p, &epochs)?,
        }
        let (seq, prev, head) = chain(&r);
        let n = i64::try_from(seq).map_err(|_| invalid("sequence overflow"))?;
        if matches!(
            r,
            Record::Manifest(_) | Record::Social(_) | Record::Epoch(_)
        ) {
            let prior=sqlx::query_scalar::<_,Vec<u8>>("SELECT data FROM journal WHERE repo=? AND kind=? AND stream=? AND seq<=? ORDER BY seq DESC LIMIT 1").bind(id).bind(kind(&r)).bind(&stream).bind(n).fetch_optional(&mut *tx).await?;
            if let Some(bytes) = prior {
                let old = metadata(&bytes)?;
                let (old_seq, _, old_head) = chain(&old);
                if old_seq == seq {
                    if old_head == head {
                        return Ok(());
                    }
                    let proof = conflict(old, r)?;
                    verify_proof(&proof, &epochs)?;
                    r = Record::Proof(proof);
                    collision = true;
                } else if live
                    && (old_seq + 1 != seq || Some(old_head) != prev || r.epoch() < old.epoch())
                {
                    return Err(invalid("broken stream"));
                }
            } else if live && (seq != 1 || prev.is_some()) {
                return Err(invalid("missing stream root"));
            }
        }
        let bytes = postcard::to_stdvec(&r)?;
        let size = bytes.len();
        // Reserve RPC tags and space to transport two conflicting statements.
        let cap = match r {
            Record::Blobs(_) => MAX_BLOB_RPC_BYTES - 1,
            Record::Proof(_) => MAX_CONTROL_RPC_BYTES - 1,
            _ => (MAX_CONTROL_RPC_BYTES - 4) / 2,
        };
        if size > cap {
            return Err(invalid("record exceeds frame limit"));
        }
        let hash = blake3::hash(&bytes).as_bytes().to_vec();
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM journal WHERE repo=? AND hash=?)")
                .bind(id)
                .bind(&hash)
                .fetch_one(&mut *tx)
                .await?;
        if exists {
            return Ok(());
        }
        let root = epochs
            .first()
            .or(match &r {
                Record::Epoch(e) => Some(e),
                _ => None,
            })
            .ok_or(P2pError::NotFound)?;
        self.check_storage_quota(tx, id, epoch_bundle_hash(root), size as u64)
            .await?;
        match &mut r {
            Record::Blobs(page) => {
                tokio::fs::create_dir_all(self.base.join(id.to_string())).await?;
                for (i, c) in page.chunks.drain(..).enumerate() {
                    let h = ciphertext_hash(&c);
                    let path = self.file(id, h);
                    if path.exists() {
                        if self.read_chunk(id, h).await? != c {
                            return Err(invalid("ciphertext already bound to another blob"));
                        }
                    } else {
                        let tmp = path.with_extension(Uuid::new_v4().to_string());
                        if let Err(e) = tokio::fs::write(&tmp, postcard::to_stdvec(&c)?).await {
                            let _ = tokio::fs::remove_file(&tmp).await;
                            return Err(e.into());
                        }
                        if let Err(e) = tokio::fs::rename(&tmp, &path).await {
                            let _ = tokio::fs::remove_file(&tmp).await;
                            return Err(e.into());
                        }
                        created.push(path);
                    }
                    sqlx::query("INSERT INTO chunks VALUES(?,?,?,?,?)")
                        .bind(id)
                        .bind(&hash)
                        .bind(i as i64)
                        .bind(c.blob_id.to_vec())
                        .bind(h.to_vec())
                        .execute(&mut *tx)
                        .await?;
                }
            }
            Record::Proof(p) => {
                if p.stream().is_none_or(|s| active(epochs.last(), s)) {
                    sqlx::query("INSERT OR IGNORE INTO quarantine VALUES(?,?)")
                        .bind(id)
                        .bind(&stream)
                        .execute(&mut *tx)
                        .await?;
                }
            }
            Record::Epoch(e) => {
                let blocked =
                    sqlx::query_scalar::<_, Vec<u8>>("SELECT stream FROM quarantine WHERE repo=?")
                        .bind(id)
                        .fetch_all(&mut *tx)
                        .await?;
                for bytes in blocked {
                    if !bytes.is_empty() && !active(Some(e), postcard::from_bytes(&bytes)?) {
                        sqlx::query("DELETE FROM quarantine WHERE repo=? AND stream=?")
                            .bind(id)
                            .bind(bytes)
                            .execute(&mut *tx)
                            .await?;
                    }
                }
            }
            _ => {}
        }
        let journal_len: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM journal WHERE repo=?")
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
        sqlx::query("INSERT INTO journal VALUES(?,?,?,?,?,?,?,?)")
            .bind(id)
            .bind(journal_len)
            .bind(hash)
            .bind(kind(&r))
            .bind(stream)
            .bind(n)
            .bind(postcard::to_stdvec(&r)?)
            .bind(size as i64)
            .execute(&mut *tx)
            .await?;

        if collision {
            Err(P2pError::Equivocation)
        } else {
            Ok(())
        }
    }
}
pub(crate) struct PendingRestore<'a> {
    tx: sqlx::Transaction<'a, sqlx::Sqlite>,
    created: Vec<PathBuf>,
}

impl PendingRestore<'_> {
    pub(crate) async fn commit(self) -> P2pResult<()> {
        let Self { tx, created } = self;
        if let Err(e) = tx.commit().await {
            cleanup_files(&created).await;
            return Err(e.into());
        }
        Ok(())
    }

    pub(crate) async fn rollback(self) {
        let Self { tx, created } = self;
        let _ = tx.rollback().await;
        cleanup_files(&created).await;
    }
}

async fn cleanup_files(files: &[PathBuf]) {
    for path in files {
        let _ = tokio::fs::remove_file(path).await;
    }
}

fn active(epoch: Option<&EpochBundle>, s: StreamId) -> bool {
    epoch.is_some_and(|e| {
        e.members.iter().any(|m| {
            m.user_pubkey_hash == s.author_pubkey_hash
                && m.devices.iter().any(|d| d.device_id == s.device_id)
        })
    })
}
fn decode_epochs(rows: Vec<Vec<u8>>) -> P2pResult<Vec<EpochBundle>> {
    rows.iter()
        .map(|d| match metadata(d)? {
            Record::Epoch(e) => Ok(e),
            _ => Err(invalid("invalid epoch row")),
        })
        .collect()
}
