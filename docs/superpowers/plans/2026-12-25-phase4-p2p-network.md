# Netground Phase 4 — Decentralized PQC P2P Network (Aşama 1 + Aşama 2 Hooks) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build Netground's decentralized Radicle-style post-quantum P2P repository and team-chat network (`crates/ng-p2p` + standalone VPS seed binary `crates/ng-seed`) powered by `iroh 1.7` (ML-KEM QUIC) and `iroh-gossip 0.103`, integrated into `ng-core`, `ng-cli`, and `ng-desktop` with zero breaking changes to Phase 1–3 Server mode and clean Aşama 2 `PinningGate`/`StorageReceipt` hooks.

**Architecture:** Adds an additive per-author P2P replication stack alongside existing `ng-server` mode (`RepoSyncMode::{Server, P2p}`, fixed per repo at `init`/`clone`). Every peer and blind VPS seed (`ng-seed`) verifies `EpochBundle`, `SignedManifest`, `SignedSocialEvent`, and `SignedBlobBatch` hybrid `Ed25519 + ML-DSA-65` signatures without ever holding `VCS_REK` or `SOCIAL_REK`, enforces `epoch == latest_epoch` on live pushes (blocking revoked-member backdating), pins `epoch0_hash` on clone, quarantines equivocating authors via propagated `EquivocationProof`s, and exposes a pluggable `PinningGate` + `StorageProofChallenge`/`SignedStorageReceipt` hook for future Aşama 2 incentives.

**Tech Stack:** Rust (2021 edition, workspace MSRV 1.95), `iroh = "1.7.0"` (default `tls-ring-ml-kem` PQC QUIC), `iroh-gossip = "0.103.0"`, `sqlx = "0.9"` (SQLite), `postcard`, `blake3`, `base64`, existing workspace crates (`ng-crypto`, `ng-vcs`, `ng-social`, `ng-sync`, `ng-core`, `ng-cli`, `apps/ng-desktop` Tauri 2 zero-Node UI).

**Spec:** [docs/superpowers/specs/2026-12-25-netground-p2p-phase4-design.md](../specs/2026-12-25-netground-p2p-phase4-design.md)

## Global Constraints

- Pure-Rust workspace with ZERO Node.js / `npm` / `node_modules` and ZERO blockchain / payment / token crates in Aşama 1 (`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo build -p ng-desktop`, `cargo build -p ng-seed` all green with 0 warnings).
- Backward compatibility: existing Phase 1–3 `Server` mode (`SyncTransport`, `HttpWsTransport`, `LocalStatePin`, `ng-server`, `ColdBackupArchive` v1, existing `.netground/repo.bin` & `repos.json` files) stays 100% intact and all 183+ pre-existing tests remain green.
- Existing `EncryptedBlobChunk` and `SignedManifest` wire formats are NEVER broken; blind P2P blob admission authenticates via member-signed `SignedBlobBatch` (`domain = "netground-v1-p2p-blob-batch"`) and immutable `(repo_id, blob_id)` anti-poisoning.
- Zero-Knowledge boundary on `ng-seed` and relays: opaque gossip `TopicId = BLAKE3("netground-v1-p2p-topic\0" || repo_id.as_bytes())`; blind nodes never hold `VCS_REK`/`SOCIAL_REK` and never store plaintext filenames, commit messages, channels, or chat text.
- Strict offline determinism in all automated tests: `iroh` endpoints in tests MUST use `RelayMode::Disabled` + loopback `EndpointAddr`, `MemoryVault`, and `TempDir` — never touching real OS keyring, home dir, or external internet relays.
- Strict bounded network I/O on `/netground/p2p/1`: `MAX_RPC_REQUEST_BYTES = 1 MiB`, `MAX_RPC_RESPONSE_BYTES = 64 MiB`, `MAX_GOSSIP_MSG_BYTES = 16 KiB`, `MAX_BLOBS_PER_REQUEST = 64`, `MAX_CHUNK_ENVELOPE_BYTES = 4 MiB + 1 KiB`, `RPC_TIMEOUT = 30s`.
- Strict `ng-desktop` WebView security preserved: offline CSP `connect-src 'none'`, zero `innerHTML`/`eval`/external URLs/emojis, 1:1 JS↔Rust↔handler command parity enforced by `ui_static_audit.rs`.

## Review Focus

1. **Blind `ng-seed` blob poisoning & unauthenticated spam:** A peer or attacker sends unauthenticated `PushBlobs`, a `SignedBlobBatch` signed by a `ReadOnly`/revoked member, a chunk whose `BLAKE3(postcard(envelope))` mismatches `entry.ciphertext_hash`, or attempts to overwrite an existing `(repo_id, blob_id)` with different ciphertext — blind nodes must reject every case without mutating storage. *(Tested in Tasks 2 & 3)*
2. **Revoked-member epoch backdating vs. legitimate offline re-seal:** After Admin rotates `epoch 0 -> 1` revoking Mallory, Mallory's `PushManifest`/`PushSocial`/`PushBlobs` stamped `epoch = 0` must be rejected with `StaleEpoch { latest_epoch: 1 }`; meanwhile a non-revoked offline peer (Bob) automatically fetches `epoch 1` and re-seals his local commit/message under `epoch 1`. *(Tested in Tasks 2, 3 & 5)*
3. **Clone spoofed-repo substitution (`epoch0_hash` trust anchor):** A malicious peer or rogue `ng-seed` serves a self-consistent fake `Epoch 0` for `repo_id` during `clone_repo` — client must reject immediately when `BLAKE3(Epoch 0) != ticket.epoch0_hash` before writing any local repo state. *(Tested in Task 5)*
4. **Equivocation split-view attack & quarantine propagation:** A compromised member signs two conflicting manifests or social events at the same `(repo_id, author_pubkey_hash, seq)` — receiving nodes must persist `EquivocationProof`, quarantine that author (rejecting future updates from them while keeping first-seen verified history), and propagate the proof via gossip/`FetchEquivocations` to offline peers. *(Tested in Tasks 2, 3, 4 & 5)*
5. **`ng-seed` open-mode quota DoS & `ng-desktop` P2P shutdown/XSS safety:** `ng-seed` must default to `Allowlist`, enforce `max_repos` / `max_repo_bytes` / `max_total_bytes` in `OpenWithQuota`, and `ng-desktop` must close its embedded `P2pNode` cleanly on exit while rendering untrusted peer labels/tickets/equivocation alerts strictly via `textContent`. *(Tested in Tasks 3, 6 & 7)*

---

## File Structure

```text
Netground/
├── Cargo.toml                                        # Add crates/ng-p2p, crates/ng-seed, iroh, iroh-gossip, base64
├── crates/
│   ├── ng-core/
│   │   ├── src/
│   │   │   ├── store.rs                              # Add RepoSyncMode::{Server, P2p} (serde default Server)
│   │   │   └── lib.rs                                # Export RepoSyncMode + init_identity_local(vault, store)
│   │   └── tests/
│   │       └── p2p_state.rs                          # Backward-compat repo.bin/repos.json + offline identity tests
│   ├── ng-p2p/
│   │   ├── Cargo.toml
│   │   ├── src/
│   │   │   ├── lib.rs                                # Public crate API exports
│   │   │   ├── error.rs                              # P2pError enum (StaleEpoch, Equivocation, QuotaExceeded, etc.)
│   │   │   ├── protocol.rs                           # ALPN, framing, PeerTicket (ngp2p1:...), SignedBlobBatch, RPC & Gossip DTOs, EquivocationProof
│   │   │   ├── verify.rs                             # Blind PQC verifier (Epoch, Manifest, Social, BlobBatch, Equivocation detection)
│   │   │   ├── incentive_hook.rs                     # Aşama 2 hooks: PinningPolicy, PinningGate, LocalPolicyGate, StorageProofChallenge, SignedStorageReceipt
│   │   │   ├── store.rs                              # SQLite + content-addressed blob P2pRepoStore, PeerRegistry, quarantine, storage receipts
│   │   │   ├── node.rs                               # iroh 1.7 Endpoint + Router + iroh-gossip + anti-entropy sync engine + P2pEvent stream
│   │   │   └── client.rs                             # P2pClient: init, clone (epoch0_hash), push, fetch, pull, social, invite/revoke, .ngbak, receipts
│   │   └── tests/
│   │       ├── protocol_and_verify.rs                # Review Focus #1, #2, #4 unit & security tests
│   │       ├── store_ops.rs                          # Review Focus #1, #2, #4, #5 store/quarantine/quota/receipt tests
│   │       ├── p2p_sync_live.rs                      # Multi-node loopback iroh QUIC + gossip + equivocation sync tests
│   │       └── e2e_p2p_collab.rs                     # Review Focus #2, #3, #4 full Alice/Bob/Mallory E2E tests
│   ├── ng-seed/
│   │   ├── Cargo.toml
│   │   ├── src/
│   │   │   ├── lib.rs                                # Reusable SeedServer bootstrap & allowlist parser
│   │   │   └── main.rs                               # Standalone headless VPS seed daemon CLI
│   │   └── tests/
│   │       └── seed_e2e.rs                           # Alice -> blind ng-seed -> offline Bob E2E + zero-plaintext audit
│   └── ng-cli/
│       ├── Cargo.toml                                # Add ng-p2p dep
│       ├── src/
│       │   ├── commands.rs                           # --p2p flags + `ng p2p` subcommands
│       │   └── main.rs                               # Wire P2P CLI commands
│       └── tests/
│           └── e2e_p2p_cli.rs                        # CLI P2P identity/init/ticket/peer/sync tests
└── apps/
    └── ng-desktop/
        ├── Cargo.toml                                # Add ng-p2p dep
        ├── src/
        │   ├── backend.rs                            # Dual-mode (P2p | Server) routing + P2P Hub methods
        │   ├── tauri_commands.rs                     # New P2P Tauri commands (spawn_blocking/async) + P2pNode shutdown
        │   └── main.rs                               # Start embedded P2pNode, forward P2pEvent -> netground://repo-signal
        ├── tests/
        │   ├── desktop_backend.rs                    # P2P desktop backend + onboarding + peer hub tests
        │   └── ui_static_audit.rs                    # Updated 1:1 command/arg parity + p2p_view.js XSS/CSP audit
        └── ui/
            ├── index.html                            # Ensure P2P landmarks remain CSP-clean
            ├── styles/components.css                 # Minimal P2P peer/ticket/equivocation badge styles
            └── src/
                ├── bridge.js                         # Canonical P2P invoke wrappers
                ├── state.js                          # P2P status, ticket, peers, equivocations state slices
                ├── icons.js                          # Network/globe/seed SVG icons if needed
                ├── main.js                           # Serverless P2P onboarding option + P2P actions & mode routing
                └── views/
                    ├── sidebar.js                    # Rail button for P2P Ağ & Seed Merkezi + mode badge on repos
                    └── p2p_view.js                   # P2P Node Ticket, Repo Invite Ticket, Seed/Peer Manager, Sync & Equivocations
```

---

## Tasks

---

### Task 1: `ng-core` Local-First Identity & Backward-Compatible `RepoSyncMode` (`crates/ng-core`)

**Files:**
- Modify: `crates/ng-core/src/store.rs`
- Modify: `crates/ng-core/src/lib.rs`
- Create: `crates/ng-core/tests/p2p_state.rs`

**Interfaces:**
- Consumes: `ng_crypto::{UserRootIdentity, DeviceIdentity}`, `SecretVault`, `LocalStore`.
- Produces:
  - `#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)] pub enum RepoSyncMode { #[default] Server, P2p }` exported from `ng_core`.
  - `#[serde(default)] pub sync_mode: RepoSyncMode` added to `LocalRepoState` and `RepoRegistryEntry` (with helper `LocalRepoState::new_with_mode(repo_id, repo_name, epochs, sync_mode)`).
  - `pub fn init_identity_local(vault: &Arc<dyn SecretVault>, state_dir: &Path) -> Result<(IdentityBundle, UserRootIdentity), CoreError>` (generates hybrid PQC root + device keys, persists to `SecretVault` and `LocalStore::save_identity_public` without contacting any server).
  - `pub fn load_or_create_p2p_node_seed(state_dir: &Path) -> Result<Zeroizing<[u8; 32]>, CoreError>` (persists a 32-byte CSPRNG node seed at `<state_dir>/p2p_node.key` with `0o600` on Unix for stable `iroh::SecretKey` across restarts).

- [ ] **Step 1: Write failing tests in `crates/ng-core/tests/p2p_state.rs`**

Cover:
1. Legacy `repos.json` and `.netground/repo.bin` (serialized without `sync_mode`) deserialize cleanly with `sync_mode == RepoSyncMode::Server`.
2. `LocalRepoState::new_with_mode(..., RepoSyncMode::P2p)` persists and reloads `RepoSyncMode::P2p`.
3. `init_identity_local` creates valid `UserRootIdentity` + `DeviceIdentity`, stores them in `MemoryVault` and `identity_public.json`, and works with zero network.
4. `load_or_create_p2p_node_seed` generates a non-zero 32-byte seed, returns the identical seed on second call, and rejects a corrupt key file of wrong length.

- [ ] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-core --test p2p_state`
Expected: FAIL (missing `RepoSyncMode`, `init_identity_local`, `load_or_create_p2p_node_seed`).

- [ ] **Step 3: Implement `RepoSyncMode`, `init_identity_local`, and `load_or_create_p2p_node_seed`**

Keep all existing `LocalRepoState::new` and `RepoRegistryEntry` behavior 100% backward compatible. Ensure `p2p_node.key` uses atomic temp+rename with `0o600` permissions on `#[cfg(unix)]`.

- [ ] **Step 4: Run tests**

Run: `cargo test -p ng-core`
Expected: PASS (all existing `ng-core` tests + new `p2p_state` tests).

- [ ] **Step 5: Commit**

```powershell
git add crates/ng-core/
git commit -m "feat(ng-core): add RepoSyncMode, serverless init_identity_local and P2P node seed helper"
```

---

### Task 2: `ng-p2p` Wire Protocol, `PeerTicket`, Blind PQC Verifier & Aşama 2 Incentive Hooks (`crates/ng-p2p`)

**Files:**
- Modify: `Cargo.toml` (add `"crates/ng-p2p"` to workspace members, add `iroh = "1.7.0"`, `iroh-gossip = "0.103.0"`, `base64 = "0.22"` and `ng-p2p = { path = "crates/ng-p2p" }` to `[workspace.dependencies]`)
- Create: `crates/ng-p2p/Cargo.toml`
- Create: `crates/ng-p2p/src/lib.rs`
- Create: `crates/ng-p2p/src/error.rs`
- Create: `crates/ng-p2p/src/protocol.rs`
- Create: `crates/ng-p2p/src/verify.rs`
- Create: `crates/ng-p2p/src/incentive_hook.rs`
- Create: `crates/ng-p2p/tests/protocol_and_verify.rs`

**Interfaces:**
- Consumes: `ng-crypto`, `ng-vcs`, `ng-social`, `iroh` (key/ID types only in this task).
- Produces:
  - Constants: `NETGROUND_P2P_ALPN: &[u8] = b"/netground/p2p/1"`, `BLOB_BATCH_SIG_DOMAIN = "netground-v1-p2p-blob-batch"`, `MAX_RPC_REQUEST_BYTES = 1024 * 1024`, `MAX_RPC_RESPONSE_BYTES = 64 * 1024 * 1024`, `MAX_GOSSIP_MSG_BYTES = 16 * 1024`, `MAX_BLOBS_PER_REQUEST = 64`, `MAX_CHUNK_ENVELOPE_BYTES = 4 * 1024 * 1024 + 1024`.
  - `repo_gossip_topic_id(repo_id: Uuid) -> [u8; 32]` (`BLAKE3("netground-v1-p2p-topic\0" || repo_id)`).
  - `epoch_bundle_hash(epoch: &EpochBundle) -> [u8; 32]` (canonical BLAKE3 hash of `EpochBundle` for `epoch0_hash` pinning & conflict detection).
  - `PeerTicketPayload` with `encode_ticket(&self) -> Result<String, P2pError>` (`ngp2p1:<base64url>`) and `decode_ticket(s: &str) -> Result<Self, P2pError>` (rejects malformed/oversized tickets > 4 KiB).
  - `SignedBlobEntry`, `SignedBlobBatch` (`create_signed_blob_batch`, `verify_signed_blob_batch`), `P2pRequest`, `P2pResponse`, `RepoSummary`, `GossipAnnouncement`, `EquivocationProof` (`EpochConflict`, `ManifestConflict`, `SocialConflict`, plus `proof_hash(&self) -> [u8; 32]`), and length-prefixed `postcard` frame codec (`encode_frame` / `read_frame` with strict max-byte guard).
  - Blind verifier functions in `verify.rs`: `verify_epoch_admission`, `verify_manifest_admission`, `verify_social_admission`, `verify_blob_batch_admission`, `verify_equivocation_proof`.
  - Aşama 2 hooks in `incentive_hook.rs`: `PinningPolicy::{Allowlist, OpenWithQuota}`, `PinningGate` trait, `LocalPolicyGate`, `StorageProofChallenge`, `SignedStorageReceipt`, `sign_storage_receipt`, `verify_storage_receipt`.

- [ ] **Step 1: Write failing tests in `crates/ng-p2p/tests/protocol_and_verify.rs` (covering Review Focus #1, #2, #4)**

Cover:
1. `PeerTicket` roundtrip (`ngp2p1:...` with `repo_id` + `epoch0_hash` + `relay_url` + `direct_addrs`) and rejection of wrong prefix, tampered base64, oversized payload, invalid version.
2. `SignedBlobBatch` verification: valid `Admin`/`Member` batch passes; `ReadOnly` member fails; wrong `ciphertext_hash` fails; oversized chunk (> 4 MiB + 1 KiB) fails; stale `epoch < latest_epoch` returns `P2pError::StaleEpoch`.
3. Blind manifest & social admission: valid `Member` passes without any `VCS_REK`/`SOCIAL_REK`; `ReadOnly` fails; revoked member at `epoch < latest_epoch` returns `StaleEpoch`; forged signature fails.
4. `EquivocationProof` verification: two valid distinct manifests/social events/epochs at the same `(repo_id, author, seq)` / `(repo_id, epoch)` verify as a valid proof; identical duplicates or invalid signatures are rejected as fake proofs.
5. `LocalPolicyGate` (`Allowlist` with optional `epoch0_hash` pin, `OpenWithQuota` enforcing `max_repos`, `max_repo_bytes`, `max_total_bytes`) and `StorageProofChallenge` / `SignedStorageReceipt` sign & verify roundtrip (rejecting tampered blob bytes or wrong nonce).

- [ ] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-p2p --test protocol_and_verify`
Expected: FAIL (unimplemented crate/modules).

- [ ] **Step 3: Implement `crates/ng-p2p` (`error.rs`, `protocol.rs`, `verify.rs`, `incentive_hook.rs`, `lib.rs`)**

Verify `iroh = "1.7.0"` and `iroh-gossip = "0.103.0"` resolve and compile cleanly on Windows MSVC with existing workspace dependencies.

- [ ] **Step 4: Run tests**

Run: `cargo test -p ng-p2p --test protocol_and_verify`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add Cargo.toml Cargo.lock crates/ng-p2p/
git commit -m "feat(ng-p2p): add P2P wire protocol, PeerTicket, blind PQC verifier and Phase 2 pinning hooks"
```

---

### Task 3: `ng-p2p` Per-Author SQLite & Content-Addressed Encrypted Store (`crates/ng-p2p/src/store.rs`)

**Files:**
- Create: `crates/ng-p2p/src/store.rs`
- Modify: `crates/ng-p2p/src/lib.rs`
- Create: `crates/ng-p2p/tests/store_ops.rs`

**Interfaces:**
- Consumes: `protocol.rs`, `verify.rs`, `incentive_hook.rs`, `sqlx` (SQLite).
- Produces:
  - `P2pRepoStore`:
    - `open(data_dir: &Path, pinning_gate: Arc<dyn PinningGate>) -> Result<Self, P2pError>`
    - `ingest_epoch(&self, epoch: &EpochBundle, expected_epoch0_hash: Option<[u8; 32]>) -> Result<IngestOutcome, P2pError>`
    - `ingest_manifest(&self, manifest: &SignedManifest, allow_historical: bool) -> Result<IngestOutcome, P2pError>`
    - `ingest_social_event(&self, event: &SignedSocialEvent, allow_historical: bool) -> Result<IngestOutcome, P2pError>`
    - `ingest_blob_batch(&self, batch: &SignedBlobBatch, blobs: &[EncryptedBlobChunk]) -> Result<usize, P2pError>`
    - `ingest_blobs_trusted_local(&self, repo_id: Uuid, blobs: &[EncryptedBlobChunk]) -> Result<usize, P2pError>` *(or via `ingest_blob_batch` signed by local device — prefer uniform signed path!)*
    - `ingest_equivocation_proof(&self, proof: &EquivocationProof) -> Result<bool, P2pError>`
    - `get_repo_summary(&self, repo_id: Uuid) -> Result<Option<RepoSummary>, P2pError>`
    - `list_epochs(&self, repo_id: Uuid, since_epoch: u64) -> Result<Vec<EpochBundle>, P2pError>`
    - `fetch_manifests_since(&self, repo_id: Uuid, since_by_author: &BTreeMap<[u8; 32], u64>) -> Result<Vec<SignedManifest>, P2pError>`
    - `latest_manifests_by_author(&self, repo_id: Uuid) -> Result<Vec<SignedManifest>, P2pError>`
    - `fetch_social_since(&self, repo_id: Uuid, since_by_author: &BTreeMap<[u8; 32], u64>) -> Result<Vec<SignedSocialEvent>, P2pError>`
    - `get_blobs(&self, repo_id: Uuid, blob_ids: &[[u8; 32]]) -> Result<Vec<EncryptedBlobChunk>, P2pError>`
    - `list_equivocations(&self, repo_id: Uuid) -> Result<Vec<EquivocationProof>, P2pError>`
    - `is_author_quarantined(&self, repo_id: Uuid, author: [u8; 32]) -> Result<bool, P2pError>`
    - `answer_storage_challenge(&self, challenge: &StorageProofChallenge, signer: &iroh::SecretKey) -> Result<SignedStorageReceipt, P2pError>`
  - `PeerRegistry` (JSON persisted atomically at `<data_dir>/p2p_peers.json`): `add_peer`, `remove_peer`, `list_peers`, `peers_for_repo(repo_id)`.

- [ ] **Step 1: Write failing tests in `crates/ng-p2p/tests/store_ops.rs` (covering Review Focus #1, #2, #4, #5)**

Cover:
1. Per-author manifest & social ingestion: Alice (`seq 1, 2`) and Bob (`seq 1`) ingest concurrently with zero conflict; gaps (`seq 3` before `seq 2`) and broken `prev_hash` are rejected.
2. Live push vs historical sync: after `epoch 1` is ingested, live `ingest_manifest(..., allow_historical=false)` at `epoch 0` returns `StaleEpoch { latest_epoch: 1 }`, while contiguous historical sync (`allow_historical=true`) accepts `epoch 0 -> epoch 1` monotonically and rejects `epoch 1 -> epoch 0` regression.
3. Equivocation & quarantine: ingesting a second conflicting valid `SignedManifest` at `(repo_id, alice, 1)` persists `EquivocationProof::ManifestConflict`, marks `alice` quarantined, and subsequent `seq 2` from `alice` is rejected with `AuthorQuarantined`!
4. Blob anti-poisoning & quota: ingesting a valid `SignedBlobBatch` stores chunks on disk; re-ingesting the same `blob_id` with identical ciphertext is idempotent; attempting to overwrite `(repo_id, blob_id)` with different ciphertext fails with `BlobConflict`; exceeding `OpenWithQuota` fails with `QuotaExceeded`.
5. `answer_storage_challenge` produces a `SignedStorageReceipt` that passes `verify_storage_receipt` and fails if a blob file on disk is tampered or missing.

- [ ] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-p2p --test store_ops`
Expected: FAIL.

- [ ] **Step 3: Implement `crates/ng-p2p/src/store.rs`**

Use SQLite WAL mode, atomic temp+rename blob writes under `<data_dir>/p2p-blobs/<repo_id>/<hex_blob_id>.bin`, strict path safety (hex-only filenames), and transactional quarantine updates.

- [ ] **Step 4: Run tests**

Run: `cargo test -p ng-p2p --test store_ops`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add crates/ng-p2p/
git commit -m "feat(ng-p2p): implement per-author SQLite/blob P2pRepoStore with quarantine and quotas"
```

---

### Task 4: `ng-p2p` `iroh 1.7` QUIC + `iroh-gossip` Live Node & Anti-Entropy Sync Engine (`crates/ng-p2p/src/node.rs`)

**Files:**
- Create: `crates/ng-p2p/src/node.rs`
- Modify: `crates/ng-p2p/src/lib.rs`
- Create: `crates/ng-p2p/tests/p2p_sync_live.rs`

**Interfaces:**
- Consumes: `iroh`, `iroh_gossip`, `store.rs`, `protocol.rs`, `verify.rs`, `incentive_hook.rs`.
- Produces:
  - `P2pNodeConfig { data_dir: PathBuf, secret_key: iroh::SecretKey, enable_relay: bool, bind_port: Option<u16>, label: Option<String>, pinning_gate: Arc<dyn PinningGate> }`.
  - `P2pEvent` enum (`EpochSynced`, `ManifestSynced`, `SocialSynced`, `EquivocationDetected`, `PeerConnected`, `PeerSyncFailed`).
  - `P2pNode`:
    - `start(config: P2pNodeConfig) -> Result<Self, P2pError>`
    - `node_id(&self) -> iroh::EndpointId`
    - `ticket(&self, repo_id: Option<Uuid>, epoch0_hash: Option<[u8; 32]>) -> Result<PeerTicketPayload, P2pError>`
    - `store(&self) -> &Arc<P2pRepoStore>`
    - `subscribe_events(&self) -> broadcast::Receiver<P2pEvent>`
    - `join_repo_topic(&self, repo_id: Uuid, bootstrap_peers: Vec<PeerTicketPayload>) -> Result<(), P2pError>`
    - `broadcast_announcement(&self, repo_id: Uuid, ann: GossipAnnouncement) -> Result<(), P2pError>`
    - `sync_repo_with_peer(&self, repo_id: Uuid, peer: &PeerTicketPayload, expected_epoch0_hash: Option<[u8; 32]>) -> Result<SyncReport, P2pError>`
    - `push_to_peer(&self, repo_id: Uuid, peer: &PeerTicketPayload, epochs: &[EpochBundle], manifests: &[SignedManifest], social: &[SignedSocialEvent], blob_batch: Option<(&SignedBlobBatch, &[EncryptedBlobChunk])>) -> Result<(), P2pError>`
    - `request_storage_receipt(&self, peer: &PeerTicketPayload, challenge: StorageProofChallenge) -> Result<SignedStorageReceipt, P2pError>`
    - `shutdown(&self)` / `async fn close(self)` (idempotent clean shutdown of `Router`, `Gossip`, and `Endpoint`).

- [ ] **Step 1: Write failing tests in `crates/ng-p2p/tests/p2p_sync_live.rs` (loopback `enable_relay: false`)**

Cover:
1. Two live `P2pNode`s on loopback exchange `EpochBundle`, per-author `SignedManifest`, `SignedSocialEvent`, and `SignedBlobBatch` over real `iroh 1.7` ML-KEM QUIC (`NETGROUND_P2P_ALPN`) via `sync_repo_with_peer` and `push_to_peer`.
2. Gossip live propagation: Node A joins repo topic with Node B, broadcasts `NewSocialHead`, and Node B receives `P2pEvent::SocialSynced` automatically over `iroh-gossip` + anti-entropy pull!
3. Equivocation propagation: Node A detects an `EquivocationProof`, Node B syncs with Node A via `sync_repo_with_peer`, and Node B receives & persists the `EquivocationProof` + quarantines the offending author (`P2pEvent::EquivocationDetected`).
4. Live `request_storage_receipt` over QUIC returns a cryptographically verified `SignedStorageReceipt`.
5. Oversized RPC frame (> `MAX_RPC_REQUEST_BYTES`) is cleanly rejected without crashing or OOMing the peer handler.

- [ ] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-p2p --test p2p_sync_live`
Expected: FAIL.

- [ ] **Step 3: Implement `crates/ng-p2p/src/node.rs`**

Use `iroh::Endpoint` (`RelayMode::Disabled` when `!config.enable_relay`, default `presets::N0` when `enable_relay`), `iroh::protocol::Router`, `iroh_gossip::net::Gossip`, `tokio::time::timeout(RPC_TIMEOUT, ...)` on all RPC I/O, and bounded semaphore on concurrent incoming RPC streams.

- [ ] **Step 4: Run tests**

Run: `cargo test -p ng-p2p --test p2p_sync_live`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add crates/ng-p2p/
git commit -m "feat(ng-p2p): implement iroh 1.7 ML-KEM QUIC P2pNode, gossip and anti-entropy sync"
```

---

### Task 5: `ng-p2p` High-Level `P2pClient` & Multi-Developer E2E Collaboration (`crates/ng-p2p/src/client.rs`)

**Files:**
- Create: `crates/ng-p2p/src/client.rs`
- Modify: `crates/ng-p2p/src/lib.rs`
- Create: `crates/ng-p2p/tests/e2e_p2p_collab.rs`

**Interfaces:**
- Consumes: `P2pNode`, `P2pRepoStore`, `PeerRegistry`, `ng-core` (`SecretVault`, `LocalStore`, `HumanApprovalGate`, `LocalRepoState`, `RepoSyncMode`, `ColdBackupArchive`), `ng-vcs`, `ng-social`, `ng-crypto`.
- Produces:
  - `P2pClient`:
    - `new(node: Arc<P2pNode>, vault: Arc<dyn SecretVault>, approval_gate: Arc<dyn HumanApprovalGate>, state_dir: PathBuf) -> Self`
    - `init_repo(&self, path: &Path, repo_name: &str, policy: RepoPolicy) -> Result<(RepoInfo, PeerTicketPayload), P2pError>`
    - `clone_repo(&self, ticket: &PeerTicketPayload, dest_path: &Path) -> Result<PullSummary, P2pError>` *(enforces `ticket.repo_id` AND `ticket.epoch0_hash` trust anchor!)*
    - `push(&self, path: &Path, ping_message: Option<&str>) -> Result<PushSummary, P2pError>` *(syncs epochs first -> enforces `strict_human_presence` -> creates cumulative `pack_manifest` + `SignedBlobBatch` + per-author `SignedManifest` -> pushes & gossips to peers; auto-re-seals if `StaleEpoch`!)*
    - `fetch(&self, path: &Path) -> Result<FetchSummary, P2pError>` *(syncs all configured peers -> downloads deduplicated missing blobs -> imports Git objects -> updates `refs/remotes/p2p/<short_author>/<branch>`)*
    - `pull(&self, path: &Path) -> Result<PullSummary, P2pError>` *(fetches + checks out fast-forward/latest head or reports divergent peer heads cleanly without overwriting dirty worktree)*
    - `send_social_event(&self, path: &Path, kind: SocialEventKind) -> Result<SignedSocialEvent, P2pError>` *(enforces non-`ReadOnly` + `strict_human_presence`, appends to author's chain, pushes & gossips)*
    - `read_feed(&self, path: &Path) -> Result<Vec<VerifiedSocialEvent>, P2pError>` *(merges all non-quarantined authors' verified decrypted events sorted by `(created_at_unix, author_pubkey_hash, seq)`)*
    - `invite_member(&self, path: &Path, invite: &MemberInviteBundle, role: Role) -> Result<u64, P2pError>`
    - `revoke_member(&self, path: &Path, member_pubkey_hash: [u8; 32]) -> Result<u64, P2pError>`
    - `update_repo_policy(&self, path: &Path, patch: RepoPolicyPatch) -> Result<u64, P2pError>`
    - `export_cold_backup(&self, path: &Path, out_path: &Path) -> Result<(), P2pError>` *(produces v1 `ColdBackupArchive` cleanly)*

- [ ] **Step 1: Write failing E2E tests in `crates/ng-p2p/tests/e2e_p2p_collab.rs` (covering Review Focus #2, #3, #4)**

Cover:
1. **Serverless Alice ↔ Bob Radicle-style collaboration:** Alice & Bob initialize local identities (`init_identity_local`, ZERO `ng-server`), Alice creates a P2P repo, invites Bob, shares repo ticket (`repo_id + epoch0_hash`), Bob clones directly from Alice over loopback QUIC. Both make offline commits AND send `"knk güncelledim"` chat messages concurrently without coordination -> sync -> zero transport conflict, both chat messages appear in deterministic merged order, and both commits are imported under `refs/remotes/p2p/...`!
2. **Clone spoofed-repo attack rejected (Review Focus #3):** Mallory serves a self-consistent fake `Epoch 0` under Alice's `repo_id`; Bob's `clone_repo` with Alice's `epoch0_hash` ticket rejects immediately with `Epoch0HashMismatch` and leaves `dest_path` clean.
3. **Revocation & offline re-seal (Review Focus #2):** Alice revokes Mallory (`epoch 0 -> 1`). Mallory's attempt to push a manifest/message stamped `epoch 0` is rejected with `StaleEpoch`, while Bob (still active) commits offline and his `push` automatically syncs `epoch 1` and seals under `epoch 1`.
4. **Equivocation quarantine E2E (Review Focus #4):** Compromised member signs conflicting manifests at `seq = 2`; peer detects & quarantines them and refuses `seq = 3`.

- [ ] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-p2p --test e2e_p2p_collab`
Expected: FAIL.

- [ ] **Step 3: Implement `crates/ng-p2p/src/client.rs`**

Reuse `ng-core`'s approval gate, `ng-vcs` pack/checkout/status helpers, and `ng-social` crypto helpers cleanly without duplicating cryptography.

- [ ] **Step 4: Run tests**

Run: `cargo test -p ng-p2p --test e2e_p2p_collab`
Expected: PASS.

- [ ] **Step 5: Commit**

```powershell
git add crates/ng-p2p/
git commit -m "feat(ng-p2p): implement P2pClient for serverless Radicle-style E2EE collaboration"
```

---

### Task 6: Standalone Blind VPS Seed Daemon (`crates/ng-seed`) & CLI P2P Commands (`crates/ng-cli`)

**Files:**
- Modify: `Cargo.toml` (add `"crates/ng-seed"` to workspace members)
- Create: `crates/ng-seed/Cargo.toml`
- Create: `crates/ng-seed/src/lib.rs`
- Create: `crates/ng-seed/src/main.rs`
- Create: `crates/ng-seed/tests/seed_e2e.rs`
- Modify: `crates/ng-cli/Cargo.toml` (add `ng-p2p`)
- Modify: `crates/ng-cli/src/commands.rs`
- Modify: `crates/ng-cli/src/main.rs`
- Create: `crates/ng-cli/tests/e2e_p2p_cli.rs`

**Interfaces:**
- Consumes: `ng-p2p` (`P2pNode`, `P2pNodeConfig`, `P2pClient`, `PinningPolicy`, `LocalPolicyGate`, `PeerRegistry`), `ng-core` (`init_identity_local`, `RepoSyncMode`).
- Produces:
  - Standalone binary `ng-seed`:
    - Flags: `--data-dir <path>` (default `./ng-seed-data`), `--policy <allowlist|open>` (default `allowlist`), `--allow-repo <uuid[:epoch0_hash]>` (repeatable), `--max-repos <64>`, `--max-repo-mb <256>`, `--max-total-mb <2048>`, `--bind-port <u16>`, `--label <string>`, `--no-relay`.
    - Prints its `ngp2p1:...` `PeerTicket` on startup and shuts down cleanly on `Ctrl+C`.
  - CLI commands in `ng-cli`:
    - `ng identity init --p2p` (offline P2P root + device key generation, no `--server` required).
    - `ng repo init --p2p ...` and `ng clone --p2p <ticket> <dest>`.
    - `ng p2p status`, `ng p2p ticket [--repo <path>]`, `ng p2p peer add <ticket> [--repo <uuid>]`, `ng p2p peer list`, `ng p2p peer remove <node_id>`, `ng p2p sync [path]`, `ng p2p equivocations [path]`.

- [ ] **Step 1: Write failing tests in `crates/ng-seed/tests/seed_e2e.rs` and `crates/ng-cli/tests/e2e_p2p_cli.rs` (covering Review Focus #5)**

Cover:
1. **Alice → blind `ng-seed` → offline Bob:** Alice pushes encrypted repo + `"knk güncelledim"` ping to `ng-seed` (configured in `Allowlist` mode) and then shuts down completely; Bob starts later, clones & reads Alice's commit + `"knk güncelledim"` message from `ng-seed`. Scan every byte of `ng-seed`'s SQLite DB and blob files to assert **ZERO plaintext** (neither file content, filename, repo name, nor chat message appears anywhere on `ng-seed`'s disk!).
2. **`ng-seed` allowlist & quota enforcement:** Unlisted repo is rejected in `Allowlist` mode; oversized batch exceeding `--max-repo-mb` is rejected in `OpenWithQuota` mode.
3. **CLI P2P commands:** Argument parsing for all new `ng p2p ...` and `--p2p` flags, plus live CLI execution of `identity init --p2p` + `peer add/list/remove` + `ticket` generation.

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p ng-seed` and `cargo test -p ng-cli --test e2e_p2p_cli`
Expected: FAIL.

- [ ] **Step 3: Implement `crates/ng-seed` and `crates/ng-cli` P2P wiring**

Sanitize any untrusted peer labels/strings printed to terminal (reusing `ng-cli`'s ANSI/control-char sanitizer).

- [ ] **Step 4: Run tests & build `ng-seed`**

Run: `cargo test -p ng-seed; cargo test -p ng-cli; cargo build -p ng-seed`
Expected: PASS, and `target/debug/ng-seed.exe` builds cleanly.

- [ ] **Step 5: Commit**

```powershell
git add Cargo.toml Cargo.lock crates/ng-seed/ crates/ng-cli/
git commit -m "feat(ng-seed,ng-cli): add blind VPS P2P seed daemon and CLI P2P commands"
```

---

### Task 7: `ng-desktop` Serverless P2P Mode, Live Gossip Signals & P2P Network / Seed Hub UI (`apps/ng-desktop`)

**Files:**
- Modify: `apps/ng-desktop/Cargo.toml` (add `ng-p2p`)
- Modify: `apps/ng-desktop/src/backend.rs`
- Modify: `apps/ng-desktop/src/tauri_commands.rs`
- Modify: `apps/ng-desktop/src/main.rs`
- Modify: `apps/ng-desktop/ui/src/bridge.js`
- Modify: `apps/ng-desktop/ui/src/state.js`
- Modify: `apps/ng-desktop/ui/src/icons.js`
- Modify: `apps/ng-desktop/ui/src/main.js`
- Modify: `apps/ng-desktop/ui/src/views/sidebar.js`
- Create: `apps/ng-desktop/ui/src/views/p2p_view.js`
- Modify: `apps/ng-desktop/ui/styles/components.css`
- Modify: `apps/ng-desktop/tests/desktop_backend.rs`
- Modify: `apps/ng-desktop/tests/ui_static_audit.rs`

**Interfaces:**
- Consumes: `ng-p2p` (`P2pNode`, `P2pClient`, `PeerRegistry`, `PeerTicketPayload`, `P2pEvent`, `EquivocationProof`), `ng-core` (`RepoSyncMode`, `init_identity_local`).
- Produces:
  - Dual-mode `DesktopBackend` (routes `commit_and_push`, `fetch_repo`, `pull_repo`, `send_channel_message`, `send_commit_ping`, `send_review_comment`, `read_channel_messages`, `invite_member`, `revoke_member`, `update_repo_policy`, `export_cold_backup` cleanly by each repo's `RepoSyncMode`).
  - New canonical Tauri commands (1:1 in `bridge.js`, `tauri_commands.rs`, `main.rs` — all heavy work offloaded via `spawn_blocking` / async):
    - `init_identity_p2p` — serverless local PQC identity creation (no `ng-server` needed!)
    - `init_repo_p2p` — create a new encrypted P2P repo + return workspace & repo invite ticket
    - `clone_repo_p2p` — clone from a `ngp2p1:...` ticket (verifying `epoch0_hash`)
    - `get_p2p_status` — own `node_id`, own `PeerTicket`, peer list, per-repo equivocation counts, relay/online status
    - `get_repo_p2p_ticket` — generate shareable `ngp2p1:...` invite ticket pinned to `(repo_id, epoch0_hash)`
    - `add_p2p_peer` — add teammate or VPS `ng-seed` ticket
    - `remove_p2p_peer` — remove peer by `node_id`
    - `sync_p2p_repo` — trigger immediate anti-entropy sync with all configured peers/seeds
    - `list_p2p_equivocations` — return any detected `EquivocationProof` summaries for Zero-Trust UI alert
  - Embedded `P2pNode` started in `apps/ng-desktop/src/main.rs`, forwarding `P2pEvent` into `netground://repo-signal` and calling `p2p_node.shutdown()` cleanly inside `AppState::shutdown()`.
  - UI additions (strictly XSS-safe `textContent` + inline SVGs, zero `innerHTML`, offline CSP `connect-src 'none'`):
    - **Onboarding:** Clear toggle between **"Merkeziyetsiz P2P (Sunucusuz — Önerilen)"** (1-click local PQC identity + immediate P2P repo creation!) and **"Kör Sunucu (`ng-server`)"**.
    - **Zone 1 Rail + `p2p_view.js`:** Dedicated **"P2P Ağ & Seed Merkezi"** view displaying own Node Ticket (1-click copy), active repo's `epoch0_hash`-pinned Invite Ticket, connected peers/VPS seed list, "Eş / VPS Seed Ekle" form, "Şimdi Eşitle" button, and Zero-Trust `Equivocation` warning banner when any conflict proof exists.
    - **Sidebar & Repo Modal:** Badge distinguishing `P2P` vs `Sunucu` repos; "Yeni Depo veya Klonla" supports both P2P (with Ticket clone!) and Server repos.

- [ ] **Step 1: Extend `tests/ui_static_audit.rs` and `tests/desktop_backend.rs` with failing tests (covering Review Focus #5 & 1:1 command parity)**

Cover:
1. `ui_static_audit.rs`: assert `ui/src/views/p2p_view.js` exists, passes all XSS/CSP/external-URL/emoji checks, is wired in `main.js`, and all **49** canonical commands match 1:1 across `bridge.js` ↔ `tauri_commands.rs` ↔ `main.rs` (`tauri::generate_handler!`).
2. `desktop_backend.rs`: serverless P2P onboarding (`init_identity_p2p` + `init_repo_p2p` + `send_channel_message` + `commit_and_push` with ZERO `ng-server`!), adding a peer/seed ticket, live loopback sync between two `DesktopBackend` instances, and `AppState::shutdown()` cleanly shutting down both `DesktopApprovalBridge` and `P2pNode`!

- [ ] **Step 2: Run tests to verify failure**

Run: `cargo test -p ng-desktop`
Expected: FAIL.

- [ ] **Step 3: Implement `DesktopBackend` P2P routing, `tauri_commands.rs`, `main.rs`, and `ui/` P2P views**

Keep all heavy crypto/git/SQLite/network ops off the UI thread (`async fn` / `spawn_blocking`) and keep all DOM rendering 100% `textContent`-based.

- [ ] **Step 4: Run full workspace verification & build both native binaries**

Run:
```powershell
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p ng-desktop
cargo build -p ng-seed
```
Expected: ALL FIVE commands exit `0` with 0 warnings, and both `target/debug/ng-desktop.exe` and `target/debug/ng-seed.exe` build cleanly!

- [ ] **Step 5: Commit**

```powershell
git add apps/ng-desktop/
git commit -m "feat(ng-desktop): add serverless P2P mode, embedded Iroh node and P2P/Seed Hub UI"
```
