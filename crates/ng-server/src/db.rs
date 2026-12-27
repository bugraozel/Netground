//! Zero-Knowledge SQLite storage and atomic CAS/role/snapshot transactions for `ng-server`.

use std::str::FromStr;
use std::time::Duration;

use ng_crypto::{EpochBundle, Role};
use ng_social::SignedSocialEvent;
use ng_sync::SnapshotRecord;
use ng_vcs::SignedManifest;
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
use sqlx::{Row, Sqlite, SqlitePool, Transaction};
use uuid::Uuid;

use crate::{ApiError, ServerError};

/// Metadata snapshot of a repository row in SQLite.
#[derive(Clone, Debug)]
pub struct RepoRow {
    pub current_epoch: u64,
    pub current_manifest_seq: u64,
    pub latest_manifest_hash: Option<[u8; 32]>,
    pub current_social_seq: u64,
    pub latest_social_hash: Option<[u8; 32]>,
}

/// Metadata row stored in `blob_chunks` pointing to an encrypted file under `blob_dir`.
#[derive(Clone, Debug)]
pub struct BlobChunkMeta {
    pub blob_id: [u8; 32],
    pub epoch: u64,
    pub file_rel_path: String,
    pub size_bytes: u64,
}

/// Result of verifying repo existence, latest epoch bundle, and caller membership inside SQLite.
pub struct RepoAccess {
    pub repo: RepoRow,
    pub latest_epoch: EpochBundle,
    pub role: Option<Role>,
}

/// Handle wrapping a `sqlx` SQLite connection pool initialized with the zero-knowledge schema.
#[derive(Clone)]
pub struct Database {
    pool: SqlitePool,
}

impl Database {
    /// Connect to `db_url`, apply SQLite pragmas, and create all required tables if absent.
    pub async fn connect(db_url: &str) -> Result<Self, ServerError> {
        let is_memory = db_url == "sqlite::memory:" || db_url.contains(":memory:");
        let mut opts = SqliteConnectOptions::from_str(db_url)?
            .create_if_missing(true)
            .foreign_keys(true)
            .busy_timeout(Duration::from_secs(5));
        if !is_memory {
            opts = opts.journal_mode(SqliteJournalMode::Wal);
        }

        let max_conns = if is_memory { 1 } else { 8 };
        let pool = SqlitePoolOptions::new()
            .max_connections(max_conns)
            .connect_with(opts)
            .await?;

        let db = Self { pool };
        db.init_schema().await?;
        Ok(db)
    }

    async fn init_schema(&self) -> Result<(), ServerError> {
        let statements = [
            "CREATE TABLE IF NOT EXISTS profile_packets (
                repo TEXT NOT NULL, author BLOB NOT NULL, epoch INTEGER NOT NULL,
                revision INTEGER NOT NULL, request INTEGER NOT NULL, packet BLOB NOT NULL,
                PRIMARY KEY(repo, author, request)
            )",
            r#"CREATE TABLE IF NOT EXISTS identities (
                pubkey_hash BLOB PRIMARY KEY NOT NULL CHECK(length(pubkey_hash) = 32),
                verifying_key_bytes BLOB NOT NULL,
                created_at_unix INTEGER NOT NULL
            )"#,
            r#"CREATE TABLE IF NOT EXISTS auth_challenges (
                challenge_id TEXT PRIMARY KEY NOT NULL,
                pubkey_hash BLOB NOT NULL CHECK(length(pubkey_hash) = 32),
                nonce BLOB NOT NULL CHECK(length(nonce) = 32),
                expires_at_unix INTEGER NOT NULL,
                FOREIGN KEY (pubkey_hash) REFERENCES identities(pubkey_hash) ON DELETE CASCADE
            )"#,
            r#"CREATE TABLE IF NOT EXISTS sessions (
                token_hash BLOB PRIMARY KEY NOT NULL CHECK(length(token_hash) = 32),
                pubkey_hash BLOB NOT NULL CHECK(length(pubkey_hash) = 32),
                expires_at_unix INTEGER NOT NULL,
                FOREIGN KEY (pubkey_hash) REFERENCES identities(pubkey_hash) ON DELETE CASCADE
            )"#,
            r#"CREATE TABLE IF NOT EXISTS repos (
                repo_id TEXT PRIMARY KEY NOT NULL,
                current_epoch INTEGER NOT NULL,
                current_manifest_seq INTEGER NOT NULL DEFAULT 0,
                latest_manifest_hash BLOB CHECK(latest_manifest_hash IS NULL OR length(latest_manifest_hash) = 32),
                current_social_seq INTEGER NOT NULL DEFAULT 0,
                latest_social_hash BLOB CHECK(latest_social_hash IS NULL OR length(latest_social_hash) = 32),
                created_at_unix INTEGER NOT NULL
            )"#,
            r#"CREATE TABLE IF NOT EXISTS repo_members (
                repo_id TEXT NOT NULL,
                pubkey_hash BLOB NOT NULL CHECK(length(pubkey_hash) = 32),
                role TEXT NOT NULL CHECK(role IN ('Admin', 'Member', 'ReadOnly')),
                PRIMARY KEY (repo_id, pubkey_hash),
                FOREIGN KEY (repo_id) REFERENCES repos(repo_id) ON DELETE CASCADE
            )"#,
            r#"CREATE TABLE IF NOT EXISTS epochs (
                repo_id TEXT NOT NULL,
                epoch INTEGER NOT NULL,
                bundle_bytes BLOB NOT NULL,
                created_at_unix INTEGER NOT NULL,
                PRIMARY KEY (repo_id, epoch),
                FOREIGN KEY (repo_id) REFERENCES repos(repo_id) ON DELETE CASCADE
            )"#,
            r#"CREATE TABLE IF NOT EXISTS blob_chunks (
                repo_id TEXT NOT NULL,
                blob_id BLOB NOT NULL CHECK(length(blob_id) = 32),
                epoch INTEGER NOT NULL,
                file_rel_path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                created_at_unix INTEGER NOT NULL,
                PRIMARY KEY (repo_id, blob_id),
                FOREIGN KEY (repo_id) REFERENCES repos(repo_id) ON DELETE CASCADE
            )"#,
            r#"CREATE TABLE IF NOT EXISTS manifests (
                repo_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                epoch INTEGER NOT NULL,
                state_hash BLOB NOT NULL CHECK(length(state_hash) = 32),
                manifest_bytes BLOB NOT NULL,
                created_at_unix INTEGER NOT NULL,
                PRIMARY KEY (repo_id, seq),
                FOREIGN KEY (repo_id) REFERENCES repos(repo_id) ON DELETE CASCADE
            )"#,
            r#"CREATE TABLE IF NOT EXISTS social_events (
                repo_id TEXT NOT NULL,
                seq INTEGER NOT NULL,
                epoch INTEGER NOT NULL,
                event_hash BLOB NOT NULL CHECK(length(event_hash) = 32),
                event_bytes BLOB NOT NULL,
                created_at_unix INTEGER NOT NULL,
                PRIMARY KEY (repo_id, seq),
                FOREIGN KEY (repo_id) REFERENCES repos(repo_id) ON DELETE CASCADE
            )"#,
            r#"CREATE TABLE IF NOT EXISTS snapshots (
                snapshot_id TEXT PRIMARY KEY NOT NULL,
                repo_id TEXT NOT NULL,
                manifest_seq INTEGER NOT NULL,
                created_at_unix INTEGER NOT NULL,
                label_encrypted_bytes BLOB NOT NULL,
                FOREIGN KEY (repo_id) REFERENCES repos(repo_id) ON DELETE CASCADE
            )"#,
        ];

        for stmt in statements {
            sqlx::query(stmt).execute(&self.pool).await?;
        }
        Ok(())
    }

    pub(crate) async fn begin_immediate(&self) -> Result<Transaction<'_, Sqlite>, ApiError> {
        self.pool
            .begin_with("BEGIN IMMEDIATE")
            .await
            .map_err(db_err)
    }

    pub(crate) async fn fetch_profile_packet(
        &self,
        repo: Uuid,
        author: [u8; 32],
        epoch: u64,
        after: u64,
        request: bool,
    ) -> Result<Option<Vec<u8>>, ApiError> {
        sqlx::query_scalar("SELECT packet FROM profile_packets WHERE repo=? AND author=? AND epoch=? AND revision>? AND request=?
            AND epoch=(SELECT current_epoch FROM repos WHERE repo_id=?)")
            .bind(repo.to_string()).bind(author.to_vec()).bind(epoch as i64)
            .bind(i64::try_from(after).unwrap_or(i64::MAX)).bind(request).bind(repo.to_string())
            .fetch_optional(&self.pool).await.map_err(db_err)
    }

    pub(crate) async fn store_profile_packet(
        tx: &mut Transaction<'_, Sqlite>,
        packet: &ng_sync::profile_sync::ProfilePacket,
        bytes: &[u8],
    ) -> Result<bool, ApiError> {
        sqlx::query("DELETE FROM profile_packets WHERE repo=? AND epoch<?")
            .bind(packet.repo_id.to_string())
            .bind(packet.epoch as i64)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;
        let result = sqlx::query(
            "INSERT INTO profile_packets VALUES(?,?,?,?,?,?) ON CONFLICT(repo,author,request) DO UPDATE
            SET epoch=excluded.epoch, revision=excluded.revision, packet=excluded.packet
            WHERE excluded.epoch>profile_packets.epoch OR
            (excluded.epoch=profile_packets.epoch AND excluded.revision>profile_packets.revision)",
        )
        .bind(packet.repo_id.to_string())
        .bind(packet.author.to_vec())
        .bind(packet.epoch as i64)
        .bind(packet.revision as i64)
        .bind(packet.is_request())
        .bind(bytes)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(result.rows_affected() != 0)
    }

    /// Register a pseudonymous identity; idempotent only when the verifying key matches byte-for-byte.
    pub async fn register_identity(
        &self,
        pubkey_hash: &[u8; 32],
        verifying_key_bytes: &[u8],
        created_at_unix: i64,
    ) -> Result<(), ApiError> {
        let mut tx = self.begin_immediate().await?;
        let existing: Option<Vec<u8>> =
            sqlx::query_scalar("SELECT verifying_key_bytes FROM identities WHERE pubkey_hash = ?1")
                .bind(pubkey_hash.as_slice())
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;

        match existing {
            Some(bytes) if bytes == verifying_key_bytes => {
                tx.commit().await.map_err(db_err)?;
                Ok(())
            }
            Some(_) => {
                let _ = tx.rollback().await;
                Err(ApiError::Forbidden(
                    "identity already registered with a different verifying key".into(),
                ))
            }
            None => {
                sqlx::query(
                    "INSERT INTO identities (pubkey_hash, verifying_key_bytes, created_at_unix) VALUES (?1, ?2, ?3)",
                )
                .bind(pubkey_hash.as_slice())
                .bind(verifying_key_bytes)
                .bind(created_at_unix)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
                tx.commit().await.map_err(db_err)?;
                Ok(())
            }
        }
    }

    pub async fn get_identity_verifying_key(
        &self,
        pubkey_hash: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, ApiError> {
        sqlx::query_scalar("SELECT verifying_key_bytes FROM identities WHERE pubkey_hash = ?1")
            .bind(pubkey_hash.as_slice())
            .fetch_optional(&self.pool)
            .await
            .map_err(db_err)
    }

    pub async fn store_challenge(
        &self,
        challenge_id: Uuid,
        pubkey_hash: &[u8; 32],
        nonce: &[u8; 32],
        expires_at_unix: i64,
        now_unix: i64,
    ) -> Result<(), ApiError> {
        sqlx::query("DELETE FROM auth_challenges WHERE expires_at_unix < ?1")
            .bind(now_unix)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO auth_challenges (challenge_id, pubkey_hash, nonce, expires_at_unix) VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(challenge_id.to_string())
        .bind(pubkey_hash.as_slice())
        .bind(nonce.as_slice())
        .bind(expires_at_unix)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    /// Atomically consume a challenge row so every challenge nonce is strictly single-use.
    pub async fn consume_challenge(
        &self,
        challenge_id: Uuid,
    ) -> Result<Option<([u8; 32], [u8; 32], i64)>, ApiError> {
        let row = sqlx::query(
            "DELETE FROM auth_challenges WHERE challenge_id = ?1 RETURNING pubkey_hash, nonce, expires_at_unix",
        )
        .bind(challenge_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        let Some(row) = row else {
            return Ok(None);
        };
        let pubkey_hash = to_hash32(row.try_get::<Vec<u8>, _>("pubkey_hash").map_err(db_err)?)?;
        let nonce = to_hash32(row.try_get::<Vec<u8>, _>("nonce").map_err(db_err)?)?;
        let expires_at_unix: i64 = row.try_get("expires_at_unix").map_err(db_err)?;
        Ok(Some((pubkey_hash, nonce, expires_at_unix)))
    }

    pub async fn store_session(
        &self,
        token_hash: &[u8; 32],
        pubkey_hash: &[u8; 32],
        expires_at_unix: i64,
        now_unix: i64,
    ) -> Result<(), ApiError> {
        sqlx::query("DELETE FROM sessions WHERE expires_at_unix < ?1")
            .bind(now_unix)
            .execute(&self.pool)
            .await
            .map_err(db_err)?;
        sqlx::query(
            "INSERT INTO sessions (token_hash, pubkey_hash, expires_at_unix) VALUES (?1, ?2, ?3)",
        )
        .bind(token_hash.as_slice())
        .bind(pubkey_hash.as_slice())
        .bind(expires_at_unix)
        .execute(&self.pool)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    pub async fn get_session_user(
        &self,
        token_hash: &[u8; 32],
        now_unix: i64,
    ) -> Result<Option<([u8; 32], Vec<u8>)>, ApiError> {
        let row = sqlx::query(
            r#"SELECT i.pubkey_hash, i.verifying_key_bytes
               FROM sessions s
               JOIN identities i ON i.pubkey_hash = s.pubkey_hash
               WHERE s.token_hash = ?1 AND s.expires_at_unix >= ?2"#,
        )
        .bind(token_hash.as_slice())
        .bind(now_unix)
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        let Some(row) = row else {
            return Ok(None);
        };
        let pubkey_hash = to_hash32(row.try_get::<Vec<u8>, _>("pubkey_hash").map_err(db_err)?)?;
        let vk_bytes: Vec<u8> = row.try_get("verifying_key_bytes").map_err(db_err)?;
        Ok(Some((pubkey_hash, vk_bytes)))
    }

    pub async fn create_repo(
        &self,
        bundle: &EpochBundle,
        bundle_bytes: &[u8],
        now_unix: i64,
    ) -> Result<(), ApiError> {
        let repo_id_str = bundle.repo_id.to_string();
        let epoch_i64 = to_i64(bundle.epoch)?;

        let mut tx = self.begin_immediate().await?;
        let exists: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM repos WHERE repo_id = ?1 LIMIT 1")
                .bind(&repo_id_str)
                .fetch_optional(&mut *tx)
                .await
                .map_err(db_err)?;
        if exists.is_some() {
            let _ = tx.rollback().await;
            return Err(ApiError::Forbidden("repository already exists".into()));
        }

        sqlx::query(
            "INSERT INTO repos (repo_id, current_epoch, current_manifest_seq, current_social_seq, created_at_unix) VALUES (?1, ?2, 0, 0, ?3)",
        )
        .bind(&repo_id_str)
        .bind(epoch_i64)
        .bind(now_unix)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        sqlx::query(
            "INSERT INTO epochs (repo_id, epoch, bundle_bytes, created_at_unix) VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(&repo_id_str)
        .bind(epoch_i64)
        .bind(bundle_bytes)
        .bind(now_unix)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;

        replace_repo_members(&mut tx, &repo_id_str, bundle).await?;
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn load_repo_access(
        &self,
        repo_id: Uuid,
        pubkey_hash: &[u8; 32],
    ) -> Result<Option<RepoAccess>, ApiError> {
        let mut conn = self.pool.acquire().await.map_err(db_err)?;
        load_repo_access_on(&mut conn, repo_id, pubkey_hash).await
    }

    /// Fetch epochs with `epoch >= since_epoch` in ascending order (inclusive so `since=0` includes genesis epoch 0).
    pub async fn fetch_epochs(
        &self,
        repo_id: Uuid,
        since_epoch: u64,
    ) -> Result<Vec<EpochBundle>, ApiError> {
        let since_i64 = to_i64(since_epoch)?;
        let rows = sqlx::query(
            "SELECT bundle_bytes FROM epochs WHERE repo_id = ?1 AND epoch >= ?2 ORDER BY epoch ASC",
        )
        .bind(repo_id.to_string())
        .bind(since_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let bytes: Vec<u8> = row.try_get("bundle_bytes").map_err(db_err)?;
            let bundle: EpochBundle = postcard::from_bytes(&bytes)
                .map_err(|e| ApiError::Internal(format!("corrupt epoch bundle: {e}")))?;
            out.push(bundle);
        }
        Ok(out)
    }

    pub async fn record_blob_chunks(
        &self,
        repo_id: Uuid,
        chunks: &[BlobChunkMeta],
        now_unix: i64,
    ) -> Result<(), ApiError> {
        let repo_id_str = repo_id.to_string();
        let mut tx = self.begin_immediate().await?;
        for chunk in chunks {
            let epoch_i64 = to_i64(chunk.epoch)?;
            let size_i64 = to_i64(chunk.size_bytes)?;
            sqlx::query(
                "INSERT OR IGNORE INTO blob_chunks (repo_id, blob_id, epoch, file_rel_path, size_bytes, created_at_unix) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )
            .bind(&repo_id_str)
            .bind(chunk.blob_id.as_slice())
            .bind(epoch_i64)
            .bind(&chunk.file_rel_path)
            .bind(size_i64)
            .bind(now_unix)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
        Ok(())
    }

    pub async fn lookup_blob_meta(
        &self,
        repo_id: Uuid,
        blob_id: &[u8; 32],
    ) -> Result<Option<(String, u64)>, ApiError> {
        let row = sqlx::query(
            "SELECT file_rel_path, size_bytes FROM blob_chunks WHERE repo_id = ?1 AND blob_id = ?2",
        )
        .bind(repo_id.to_string())
        .bind(blob_id.as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;
        let Some(row) = row else {
            return Ok(None);
        };
        let rel_path: String = row.try_get("file_rel_path").map_err(db_err)?;
        let size_bytes = to_u64(row.try_get::<i64, _>("size_bytes").map_err(db_err)?)?;
        Ok(Some((rel_path, size_bytes)))
    }

    pub async fn commit_epoch(
        &self,
        tx: &mut Transaction<'_, Sqlite>,
        repo_id: Uuid,
        next_epoch: &EpochBundle,
        bundle_bytes: &[u8],
        now_unix: i64,
    ) -> Result<(), ApiError> {
        let repo_id_str = repo_id.to_string();
        let epoch_i64 = to_i64(next_epoch.epoch)?;

        sqlx::query(
            "INSERT INTO epochs (repo_id, epoch, bundle_bytes, created_at_unix) VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(&repo_id_str)
        .bind(epoch_i64)
        .bind(bundle_bytes)
        .bind(now_unix)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;

        sqlx::query("UPDATE repos SET current_epoch = ?1 WHERE repo_id = ?2")
            .bind(epoch_i64)
            .bind(&repo_id_str)
            .execute(&mut **tx)
            .await
            .map_err(db_err)?;

        replace_repo_members(tx, &repo_id_str, next_epoch).await
    }

    pub async fn commit_manifest(
        &self,
        tx: &mut Transaction<'_, Sqlite>,
        manifest: &SignedManifest,
        state_hash: &[u8; 32],
        manifest_bytes: &[u8],
        now_unix: i64,
    ) -> Result<(), ApiError> {
        let repo_id_str = manifest.repo_id.to_string();
        let seq_i64 = to_i64(manifest.seq)?;
        let epoch_i64 = to_i64(manifest.epoch)?;

        sqlx::query(
            "INSERT INTO manifests (repo_id, seq, epoch, state_hash, manifest_bytes, created_at_unix) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(&repo_id_str)
        .bind(seq_i64)
        .bind(epoch_i64)
        .bind(state_hash.as_slice())
        .bind(manifest_bytes)
        .bind(now_unix)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;

        sqlx::query(
            "UPDATE repos SET current_manifest_seq = ?1, latest_manifest_hash = ?2 WHERE repo_id = ?3",
        )
        .bind(seq_i64)
        .bind(state_hash.as_slice())
        .bind(&repo_id_str)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    pub async fn fetch_latest_manifest(
        &self,
        repo_id: Uuid,
    ) -> Result<Option<SignedManifest>, ApiError> {
        let bytes: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT manifest_bytes FROM manifests WHERE repo_id = ?1 ORDER BY seq DESC LIMIT 1",
        )
        .bind(repo_id.to_string())
        .fetch_optional(&self.pool)
        .await
        .map_err(db_err)?;

        let Some(bytes) = bytes else {
            return Ok(None);
        };
        let manifest: SignedManifest = postcard::from_bytes(&bytes)
            .map_err(|e| ApiError::Internal(format!("corrupt manifest: {e}")))?;
        Ok(Some(manifest))
    }

    pub async fn commit_social_event(
        &self,
        tx: &mut Transaction<'_, Sqlite>,
        event: &SignedSocialEvent,
        event_hash: &[u8; 32],
        event_bytes: &[u8],
        now_unix: i64,
    ) -> Result<(), ApiError> {
        let repo_id_str = event.repo_id.to_string();
        let seq_i64 = to_i64(event.seq)?;
        let epoch_i64 = to_i64(event.epoch)?;

        sqlx::query(
            "INSERT INTO social_events (repo_id, seq, epoch, event_hash, event_bytes, created_at_unix) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )
        .bind(&repo_id_str)
        .bind(seq_i64)
        .bind(epoch_i64)
        .bind(event_hash.as_slice())
        .bind(event_bytes)
        .bind(now_unix)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;

        sqlx::query(
            "UPDATE repos SET current_social_seq = ?1, latest_social_hash = ?2 WHERE repo_id = ?3",
        )
        .bind(seq_i64)
        .bind(event_hash.as_slice())
        .bind(&repo_id_str)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    /// Fetch social events with `seq > since_seq` in ascending order (1-indexed feed: `since=0` returns all events).
    pub async fn fetch_social_events(
        &self,
        repo_id: Uuid,
        since_seq: u64,
    ) -> Result<Vec<SignedSocialEvent>, ApiError> {
        let since_i64 = to_i64(since_seq)?;
        let rows = sqlx::query(
            "SELECT event_bytes FROM social_events WHERE repo_id = ?1 AND seq > ?2 ORDER BY seq ASC",
        )
        .bind(repo_id.to_string())
        .bind(since_i64)
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let bytes: Vec<u8> = row.try_get("event_bytes").map_err(db_err)?;
            let event: SignedSocialEvent = postcard::from_bytes(&bytes)
                .map_err(|e| ApiError::Internal(format!("corrupt social event: {e}")))?;
            out.push(event);
        }
        Ok(out)
    }

    pub async fn manifest_exists(
        &self,
        tx: &mut Transaction<'_, Sqlite>,
        repo_id: Uuid,
        manifest_seq: u64,
    ) -> Result<bool, ApiError> {
        let seq_i64 = to_i64(manifest_seq)?;
        let found: Option<i64> =
            sqlx::query_scalar("SELECT 1 FROM manifests WHERE repo_id = ?1 AND seq = ?2 LIMIT 1")
                .bind(repo_id.to_string())
                .bind(seq_i64)
                .fetch_optional(&mut **tx)
                .await
                .map_err(db_err)?;
        Ok(found.is_some())
    }

    pub async fn insert_snapshot(
        &self,
        tx: &mut Transaction<'_, Sqlite>,
        snapshot_id: Uuid,
        repo_id: Uuid,
        manifest_seq: u64,
        created_at_unix: i64,
        label_encrypted_bytes: &[u8],
    ) -> Result<(), ApiError> {
        let seq_i64 = to_i64(manifest_seq)?;
        sqlx::query(
            "INSERT INTO snapshots (snapshot_id, repo_id, manifest_seq, created_at_unix, label_encrypted_bytes) VALUES (?1, ?2, ?3, ?4, ?5)",
        )
        .bind(snapshot_id.to_string())
        .bind(repo_id.to_string())
        .bind(seq_i64)
        .bind(created_at_unix)
        .bind(label_encrypted_bytes)
        .execute(&mut **tx)
        .await
        .map_err(db_err)?;
        Ok(())
    }

    pub async fn list_snapshots(&self, repo_id: Uuid) -> Result<Vec<SnapshotRecord>, ApiError> {
        let rows = sqlx::query(
            "SELECT snapshot_id, repo_id, manifest_seq, created_at_unix, label_encrypted_bytes FROM snapshots WHERE repo_id = ?1 ORDER BY created_at_unix ASC, manifest_seq ASC, snapshot_id ASC",
        )
        .bind(repo_id.to_string())
        .fetch_all(&self.pool)
        .await
        .map_err(db_err)?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let sid_str: String = row.try_get("snapshot_id").map_err(db_err)?;
            let rid_str: String = row.try_get("repo_id").map_err(db_err)?;
            let seq_i64: i64 = row.try_get("manifest_seq").map_err(db_err)?;
            let created_at_unix: i64 = row.try_get("created_at_unix").map_err(db_err)?;
            let label_bytes: Vec<u8> = row.try_get("label_encrypted_bytes").map_err(db_err)?;
            let snapshot_id = Uuid::parse_str(&sid_str)
                .map_err(|e| ApiError::Internal(format!("corrupt snapshot_id: {e}")))?;
            let repo_id = Uuid::parse_str(&rid_str)
                .map_err(|e| ApiError::Internal(format!("corrupt repo_id: {e}")))?;
            let label_encrypted = postcard::from_bytes(&label_bytes)
                .map_err(|e| ApiError::Internal(format!("corrupt snapshot label: {e}")))?;
            out.push(SnapshotRecord {
                snapshot_id,
                repo_id,
                manifest_seq: to_u64(seq_i64)?,
                created_at_unix,
                label_encrypted,
            });
        }
        Ok(out)
    }
}

pub(crate) async fn load_repo_access_on(
    conn: &mut sqlx::SqliteConnection,
    repo_id: Uuid,
    pubkey_hash: &[u8; 32],
) -> Result<Option<RepoAccess>, ApiError> {
    let repo_id_str = repo_id.to_string();
    let repo_row = sqlx::query(
        r#"SELECT current_epoch, current_manifest_seq, latest_manifest_hash,
                  current_social_seq, latest_social_hash
           FROM repos WHERE repo_id = ?1"#,
    )
    .bind(&repo_id_str)
    .fetch_optional(&mut *conn)
    .await
    .map_err(db_err)?;

    let Some(repo_row) = repo_row else {
        return Ok(None);
    };

    let current_epoch = to_u64(
        repo_row
            .try_get::<i64, _>("current_epoch")
            .map_err(db_err)?,
    )?;
    let current_manifest_seq = to_u64(
        repo_row
            .try_get::<i64, _>("current_manifest_seq")
            .map_err(db_err)?,
    )?;
    let latest_manifest_hash = repo_row
        .try_get::<Option<Vec<u8>>, _>("latest_manifest_hash")
        .map_err(db_err)?
        .map(to_hash32)
        .transpose()?;
    let current_social_seq = to_u64(
        repo_row
            .try_get::<i64, _>("current_social_seq")
            .map_err(db_err)?,
    )?;
    let latest_social_hash = repo_row
        .try_get::<Option<Vec<u8>>, _>("latest_social_hash")
        .map_err(db_err)?
        .map(to_hash32)
        .transpose()?;

    let epoch_bytes: Vec<u8> =
        sqlx::query_scalar("SELECT bundle_bytes FROM epochs WHERE repo_id = ?1 AND epoch = ?2")
            .bind(&repo_id_str)
            .bind(to_i64(current_epoch)?)
            .fetch_one(&mut *conn)
            .await
            .map_err(db_err)?;
    let latest_epoch: EpochBundle = postcard::from_bytes(&epoch_bytes)
        .map_err(|e| ApiError::Internal(format!("corrupt latest epoch bundle: {e}")))?;

    let role_str: Option<String> =
        sqlx::query_scalar("SELECT role FROM repo_members WHERE repo_id = ?1 AND pubkey_hash = ?2")
            .bind(&repo_id_str)
            .bind(pubkey_hash.as_slice())
            .fetch_optional(&mut *conn)
            .await
            .map_err(db_err)?;
    let role = role_str.as_deref().map(role_from_str).transpose()?;

    Ok(Some(RepoAccess {
        repo: RepoRow {
            current_epoch,
            current_manifest_seq,
            latest_manifest_hash,
            current_social_seq,
            latest_social_hash,
        },
        latest_epoch,
        role,
    }))
}

async fn replace_repo_members(
    conn: &mut sqlx::SqliteConnection,
    repo_id_str: &str,
    bundle: &EpochBundle,
) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM repo_members WHERE repo_id = ?1")
        .bind(repo_id_str)
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;

    for member in &bundle.members {
        sqlx::query("INSERT INTO repo_members (repo_id, pubkey_hash, role) VALUES (?1, ?2, ?3)")
            .bind(repo_id_str)
            .bind(member.user_pubkey_hash.as_slice())
            .bind(role_to_str(member.role))
            .execute(&mut *conn)
            .await
            .map_err(db_err)?;
    }
    Ok(())
}

fn role_to_str(role: Role) -> &'static str {
    match role {
        Role::Admin => "Admin",
        Role::Member => "Member",
        Role::ReadOnly => "ReadOnly",
    }
}

fn role_from_str(s: &str) -> Result<Role, ApiError> {
    match s {
        "Admin" => Ok(Role::Admin),
        "Member" => Ok(Role::Member),
        "ReadOnly" => Ok(Role::ReadOnly),
        other => Err(ApiError::Internal(format!("corrupt role value: {other}"))),
    }
}

fn to_i64(v: u64) -> Result<i64, ApiError> {
    i64::try_from(v).map_err(|_| ApiError::BadRequest("integer exceeds SQLite i64 range".into()))
}

fn to_u64(v: i64) -> Result<u64, ApiError> {
    u64::try_from(v).map_err(|_| ApiError::Internal("negative integer in SQLite column".into()))
}

fn to_hash32(bytes: Vec<u8>) -> Result<[u8; 32], ApiError> {
    bytes
        .try_into()
        .map_err(|_| ApiError::Internal("corrupt 32-byte hash in SQLite".into()))
}

pub(crate) fn db_err(err: sqlx::Error) -> ApiError {
    ApiError::Internal(format!("database error: {err}"))
}
