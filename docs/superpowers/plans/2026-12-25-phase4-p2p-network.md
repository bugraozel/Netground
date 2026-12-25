# Netground Phase 4 (4A / 4B / 4C) — Decentralized PQC P2P Network Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Prerequisite:** Complete [Phase 3.1 Safety, Privacy & Migration Plan](./2026-12-25-phase3-1-safety-and-privacy.md) first (safe non-destructive `pull`/`checkout`, true orphan `FreshBaseline`, versioned `repo.bin` v1/v2 with `RepoSyncMode`, and remote HTTPS enforcement).

**Goal:** Deliver the decentralized P2P layer of Netground's post-quantum end-to-end encrypted software development platform in three clean sub-phases — **4A** (peer-to-peer `ng-p2p` over `iroh 1.7` ML-KEM QUIC), **4B** (blind VPS `ng-seed` daemon + multi-author `.ngbak` v2 + CLI P2P commands), and **4C** (`ng-desktop` serverless P2P onboarding, multi-author branch/diff & Network/Seed/Quarantine Hub UI) — with zero blockchain/token/license bloat and zero breaking changes to Server mode.

**Architecture:** Adds an additive per-device `(author_pubkey_hash, device_id)` P2P replication stack alongside existing `Server` mode. Blobs are addressed by `ciphertext_hash` so independent random-nonce encryptions of identical plaintext never collide, transferred in bounded paginated `SignedBlobBatch` pages (`MAX_BLOBS_PER_PAGE = 8`, `MAX_BLOB_RPC_BYTES = 12 MiB`, cleanly accommodating `1 MiB` plaintext chunks + AEAD + ML-DSA-65 sigs), guarded by `epoch0_hash` clone pinning, `StaleEpoch` revocation enforcement, and propagated per-device `EquivocationProof` quarantine with Admin revocation resolution.

**Tech Stack:** Rust (2021 edition, MSRV 1.95), `iroh = "1.7.0"` (default `tls-ring-ml-kem`), `iroh-gossip = "0.103.0"`, `sqlx = "0.9"` (SQLite), `postcard`, `blake3`, `base64`, existing workspace crates (`ng-crypto`, `ng-vcs`, `ng-social`, `ng-sync`, `ng-core`, `ng-cli`, `apps/ng-desktop`).

**Spec:** [docs/superpowers/specs/2026-12-25-netground-p2p-phase4-design.md](../specs/2026-12-25-netground-p2p-phase4-design.md)

## Global Constraints

- Pure-Rust workspace with ZERO Node.js / `node_modules` and ZERO blockchain / token / payment / license-DRM code in Phase 4A–4C (Free Community / Self-Host core stays 100% open; Pro/Managed Seed & `license.nglic` belong to Phase 5 after closed beta).
- `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo build -p ng-desktop`, and `cargo build -p ng-seed` all exit `0` with 0 warnings.
- Existing Phase 1–3.1 `Server` mode, `EncryptedBlobChunk`, `SignedManifest`, and legacy `.netground/repo.bin` v1 / `.ngbak` v1 files stay 100% backward compatible.
- Separate RPC frame limits so `1 MiB` encrypted chunks + hybrid signatures NEVER trip the control-plane cap:
  - `MAX_CONTROL_RPC_BYTES = 1 MiB` (summaries, epochs, manifests, social events, equivocations)
  - `MAX_CHUNK_ENVELOPE_BYTES = 1 MiB + 64 KiB` (per encrypted chunk envelope)
  - `MAX_BLOBS_PER_PAGE = 8` and `MAX_BLOB_RPC_BYTES = 12 MiB` (paginated `PushBlobs` / `FetchBlobs`)
  - `MAX_GOSSIP_MSG_BYTES = 16 KiB`, `RPC_TIMEOUT = 30s`
- Content-addressed blob storage uses `ciphertext_hash = BLAKE3(postcard(chunk.envelope))`; multiple legitimate peers encrypting identical plaintext with different random nonces (same `blob_id`, different `ciphertext_hash`) are accepted idempotently without false `BlobConflict`.
- Multi-device safety: per-author streams are keyed by `(author_pubkey_hash, device_id)` so a developer's laptop and desktop never trigger false `EquivocationProof` against each other.
- Offline determinism in tests: all `iroh` endpoints in automated tests use `RelayMode::Disabled` + loopback `EndpointAddr`, `MemoryVault`, and `TempDir`.
- `ng-desktop` offline CSP (`connect-src 'none'`), zero `innerHTML`/`eval`/external URLs/emojis, and 1:1 JS↔Rust↔handler command parity preserved.

## Review Focus

1. **Paginated blob transfer > 1 MiB & random-nonce non-collision:** Pushing a `>= 2.5 MiB` file splits into `1 MiB` chunks whose sealed envelopes + `SignedBlobBatch` exceed `1 MiB` — paginated `PushBlobs`/`FetchBlobs` must succeed cleanly, and two peers independently encrypting the same file under the same epoch (same `blob_id`, different random nonces) must sync with ZERO `BlobConflict`. *(Tested in Tasks 1, 2 & 4)*
2. **Multi-device same-user safety vs. real per-device equivocation:** Same user pushing concurrently from Device A and Device B succeeds cleanly without false equivocation; a single compromised device signing two conflicting manifests at the same `(author_pubkey_hash, device_id, seq)` triggers `EquivocationProof`, quarantines that device, propagates to offline peers, and resolves when Admin revokes the device/member in `epoch + 1`. *(Tested in Tasks 1, 2, 3 & 4)*
3. **Revoked-member epoch backdating vs. legitimate offline re-seal:** After Admin rotates `epoch 0 -> 1` revoking Mallory, Mallory's `PushManifest`/`PushSocial`/`PushBlobs` at `epoch 0` returns `StaleEpoch { latest_epoch: 1 }`; active offline Bob auto-fetches `epoch 1` and re-seals cleanly. *(Tested in Tasks 1, 2 & 4)*
4. **Clone spoofed-repo attack (`epoch0_hash` trust anchor) & multi-author `.ngbak` v2 restore:** Rogue peer serving a fake `Epoch 0` fails `clone_repo` before touching disk; multi-author P2P `.ngbak` v2 restores offline without any peer/seed while legacy `.ngbak` v1 still restores cleanly. *(Tested in Tasks 4 & 5)*
5. **`ng-seed` blind zero-plaintext + allowlist/quota DoS & `ng-desktop` P2P XSS/shutdown safety:** `ng-seed` stores zero plaintext, defaults to `Allowlist`, enforces `OpenWithQuota` limits, and `ng-desktop` shuts down its embedded `P2pNode` cleanly on exit while rendering untrusted peer labels/tickets/equivocation alerts strictly via `textContent`. *(Tested in Tasks 5 & 6)*

---

## Sub-Phase 4A — Peer-to-Peer Core (`crates/ng-p2p`)

### Task 1 (4A): `ng-p2p` Wire Protocol, `PeerTicket`, Blind PQC Verifier & `PinningPolicy` (`crates/ng-p2p`)

**Files:**
- Modify: `Cargo.toml` (add `"crates/ng-p2p"`, `iroh = "1.7.0"`, `iroh-gossip = "0.103.0"`, `base64 = "0.22"`, `ng-p2p`)
- Create: `crates/ng-p2p/Cargo.toml`
- Create: `crates/ng-p2p/src/{lib.rs,error.rs,protocol.rs,verify.rs,policy.rs}`
- Create: `crates/ng-p2p/tests/protocol_and_verify.rs`

**Interfaces:**
- Produces:
  - `NETGROUND_P2P_ALPN = b"/netground/p2p/1"`, `StreamId { author_pubkey_hash: [u8; 32], device_id: Uuid }`, `repo_gossip_topic_id(repo_id)`, `epoch_bundle_hash(&EpochBundle)`.
  - `PeerTicketPayload` (`ngp2p1:...`, includes `repo_id` + `epoch0_hash`), `P2pManifestEnvelope { device_id, manifest }`, `P2pSocialEnvelope { device_id, event }`, `SignedBlobBatch` (signed by `(author_pubkey_hash, device_id)` with `(blob_id, ciphertext_hash, ciphertext_len)`), paginated `P2pRequest`/`P2pResponse`, `GossipAnnouncement`, `EquivocationProof` (`EpochConflict`, `ManifestConflict`, `SocialConflict`), and split frame limits (`MAX_CONTROL_RPC_BYTES = 1 MiB`, `MAX_BLOB_RPC_BYTES = 12 MiB`, `MAX_CHUNK_ENVELOPE_BYTES = 1 MiB + 64 KiB`, `MAX_BLOBS_PER_PAGE = 8`).
  - Blind verifier (`verify.rs`): verifies `EpochBundle`, `P2pManifestEnvelope`, `P2pSocialEnvelope`, `SignedBlobBatch`, and `EquivocationProof` against active `Admin | Member` `device_id` keys without `VCS_REK`/`SOCIAL_REK`.
  - `PinningPolicy` (`Allowlist`, `OpenWithQuota`) & `LocalPolicyGate` in `policy.rs` (zero payment/receipt bloat).

- [ ] **Step 1: Write failing tests in `crates/ng-p2p/tests/protocol_and_verify.rs`**
- [ ] **Step 2: Run `cargo test -p ng-p2p --test protocol_and_verify` (Expected: FAIL)**
- [ ] **Step 3: Implement `crates/ng-p2p/src/{error,protocol,verify,policy,lib}.rs`**
- [ ] **Step 4: Run `cargo test -p ng-p2p --test protocol_and_verify` (Expected: PASS)**
- [ ] **Step 5: Commit (`feat(ng-p2p): add P2P wire protocol, per-device envelopes, blind verifier and pinning policy`)**

---

### Task 2 (4A): `ng-p2p` Per-Device SQLite & `ciphertext_hash` Encrypted Blob Store (`crates/ng-p2p/src/store.rs`)

**Files:**
- Create: `crates/ng-p2p/src/store.rs`
- Modify: `crates/ng-p2p/src/lib.rs`
- Create: `crates/ng-p2p/tests/store_ops.rs`

**Interfaces:**
- Produces: `P2pRepoStore` (SQLite WAL + `<data_dir>/p2p-blobs/<repo_id>/<hex_ciphertext_hash>.bin`), `PeerRegistry` (`<data_dir>/p2p_peers.json`), per-device manifest/social chains keyed by `(repo_id, author_pubkey_hash, device_id, seq)`, idempotent `(repo_id, blob_id)` lookup allowing independent random-nonce ciphertexts from valid members without false conflicts, per-device quarantine table + Admin `epoch + 1` revocation resolution, and `PinningPolicy` byte/repo quota accounting.

- [ ] **Step 1: Write failing tests in `crates/ng-p2p/tests/store_ops.rs` (incl. two peers encrypting identical plaintext with different random nonces, same-user two devices vs single-device equivocation, stale epoch, quota)**
- [ ] **Step 2: Run `cargo test -p ng-p2p --test store_ops` (Expected: FAIL)**
- [ ] **Step 3: Implement `crates/ng-p2p/src/store.rs`**
- [ ] **Step 4: Run `cargo test -p ng-p2p --test store_ops` (Expected: PASS)**
- [ ] **Step 5: Commit (`feat(ng-p2p): implement per-device P2pRepoStore with ciphertext_hash blobs and quarantine`)**

---

### Task 3 (4A): `ng-p2p` `iroh 1.7` ML-KEM QUIC + `iroh-gossip` Live Node & Paginated Anti-Entropy Sync (`crates/ng-p2p/src/node.rs`)

**Files:**
- Create: `crates/ng-p2p/src/node.rs`
- Modify: `crates/ng-p2p/src/lib.rs`
- Create: `crates/ng-p2p/tests/p2p_sync_live.rs`

**Interfaces:**
- Produces: `P2pNodeConfig`, `P2pEvent`, `P2pNode` (`start`, `node_id`, `ticket`, `subscribe_events`, `join_repo_topic`, `broadcast_announcement`, `sync_repo_with_peer`, `push_to_peer` with automatic `MAX_BLOBS_PER_PAGE = 8` pagination, `shutdown`).

- [ ] **Step 1: Write failing loopback tests in `crates/ng-p2p/tests/p2p_sync_live.rs` (incl. multi-page `> 2.5 MiB` encrypted blob push/fetch, live gossip delivery, equivocation sync, oversized control frame rejection)**
- [ ] **Step 2: Run `cargo test -p ng-p2p --test p2p_sync_live` (Expected: FAIL)**
- [ ] **Step 3: Implement `crates/ng-p2p/src/node.rs`**
- [ ] **Step 4: Run `cargo test -p ng-p2p --test p2p_sync_live` (Expected: PASS)**
- [ ] **Step 5: Commit (`feat(ng-p2p): implement iroh 1.7 ML-KEM QUIC P2pNode, gossip and paginated sync`)**

---

### Task 4 (4A): `ng-p2p` High-Level `P2pClient` & Two-Developer E2E Collaboration (`crates/ng-p2p/src/client.rs`)

**Files:**
- Create: `crates/ng-p2p/src/client.rs`
- Modify: `crates/ng-p2p/src/lib.rs`
- Create: `crates/ng-p2p/tests/e2e_p2p_collab.rs`

**Interfaces:**
- Consumes: `P2pNode`, `P2pRepoStore`, `PeerRegistry`, Phase 3.1 `checkout_ref_safely` + `export_fresh_baseline_bundle` + versioned `repo.bin` v2 + `init_identity_local`.
- Produces: `P2pClient` (`init_repo`, `clone_repo` enforcing `epoch0_hash`, `push` with auto-sync & `StaleEpoch` re-seal, `fetch`, safe non-destructive `pull` under `refs/remotes/p2p/<short_author>-<short_device>/<branch>`, `send_social_event`, `read_feed`, `invite_member`, `revoke_member`, `update_repo_policy`).

- [ ] **Step 1: Write failing E2E tests in `crates/ng-p2p/tests/e2e_p2p_collab.rs` (Alice ↔ Bob serverless concurrent offline commits + `"knk güncelledim"`, same-file independent encryption non-collision, spoofed `epoch0_hash` clone rejection, Mallory revocation `StaleEpoch` vs Bob offline re-seal, device equivocation quarantine + Admin revoke resolution)**
- [ ] **Step 2: Run `cargo test -p ng-p2p --test e2e_p2p_collab` (Expected: FAIL)**
- [ ] **Step 3: Implement `crates/ng-p2p/src/client.rs`**
- [ ] **Step 4: Run `cargo test -p ng-p2p` (Expected: PASS)**
- [ ] **Step 5: Commit (`feat(ng-p2p): implement P2pClient for serverless multi-device E2EE collaboration`)**

---

## Sub-Phase 4B — Blind VPS Seed Daemon (`ng-seed`), Multi-Author `.ngbak` v2 & CLI (`ng-cli`)

### Task 5 (4B): Blind VPS `ng-seed` Daemon, Versioned Multi-Author `.ngbak` v2 & CLI P2P Commands

**Files:**
- Modify: `Cargo.toml` (add `"crates/ng-seed"`)
- Create: `crates/ng-seed/{Cargo.toml,src/lib.rs,src/main.rs,tests/seed_e2e.rs}`
- Modify: `crates/ng-core/src/backup.rs` (add versioned `ColdBackupArchiveV2` for multi-author P2P repos while keeping `v1` read/write 100% compatible!)
- Modify: `crates/ng-p2p/src/client.rs` (`export_cold_backup_v2` / `restore_cold_backup_v2`)
- Modify: `crates/ng-cli/{Cargo.toml,src/commands.rs,src/main.rs}`
- Create: `crates/ng-cli/tests/e2e_p2p_cli.rs`

**Interfaces:**
- Produces:
  - Standalone `ng-seed` binary (`--data-dir`, `--policy allowlist|open`, `--allow-repo <uuid[:epoch0_hash]>`, `--max-repos`, `--max-repo-mb`, `--max-total-mb`, `--bind-port`, `--label`, `--no-relay`).
  - Versioned `.ngbak` v2 preserving all verified epochs, per-device manifests, per-device social streams, and deduplicated blobs, with offline restore supporting both `v1` and `v2`.
  - CLI commands: `ng identity init --p2p`, `ng repo init --p2p`, `ng clone --p2p <ticket> <dest>`, `ng p2p status|ticket|peer add|peer list|peer remove|sync|equivocations`.

- [ ] **Step 1: Write failing tests in `crates/ng-seed/tests/seed_e2e.rs` (Alice → blind `ng-seed` → offline Bob + zero-plaintext disk scan + allowlist/quota tests + `.ngbak` v2 offline restore) and `crates/ng-cli/tests/e2e_p2p_cli.rs`**
- [ ] **Step 2: Run `cargo test -p ng-seed; cargo test -p ng-cli --test e2e_p2p_cli` (Expected: FAIL)**
- [ ] **Step 3: Implement `ng-seed`, `.ngbak` v2 in `ng-core`/`ng-p2p`, and `ng-cli` P2P commands**
- [ ] **Step 4: Run `cargo test -p ng-core; cargo test -p ng-p2p; cargo test -p ng-seed; cargo test -p ng-cli; cargo build -p ng-seed` (Expected: PASS)**
- [ ] **Step 5: Commit (`feat(ng-seed,ng-core,ng-cli): add blind VPS seed daemon, multi-author .ngbak v2 and P2P CLI`)**

---

## Sub-Phase 4C — `ng-desktop` Serverless P2P Experience & Closed Beta Readiness

### Task 6 (4C): `ng-desktop` Serverless P2P Mode, Embedded `P2pNode` & P2P/Seed/Quarantine Hub UI (`apps/ng-desktop`)

**Files:**
- Modify: `apps/ng-desktop/{Cargo.toml,src/backend.rs,src/tauri_commands.rs,src/main.rs}`
- Modify: `apps/ng-desktop/ui/{styles/components.css,src/bridge.js,src/state.js,src/icons.js,src/main.js,src/views/sidebar.js}`
- Create: `apps/ng-desktop/ui/src/views/p2p_view.js`
- Modify: `apps/ng-desktop/tests/{desktop_backend.rs,ui_static_audit.rs}`

**Interfaces:**
- Produces:
  - Dual-mode `DesktopBackend` routing per-repo operations cleanly by `RepoSyncMode` (`Server` vs `P2p`), plus embedded `P2pNode` forwarding `P2pEvent` into `netground://repo-signal` and shutting down cleanly in `AppState::shutdown()`.
  - 9 new canonical Tauri commands (1:1 parity across `bridge.js` ↔ `tauri_commands.rs` ↔ `main.rs`, heavy ops offloaded via `spawn_blocking`): `init_identity_p2p`, `init_repo_p2p`, `clone_repo_p2p`, `get_p2p_status`, `get_repo_p2p_ticket`, `add_p2p_peer`, `remove_p2p_peer`, `sync_p2p_repo`, `list_p2p_equivocations`.
  - UI additions (strict offline CSP `connect-src 'none'`, zero `innerHTML`/external URLs/emojis): serverless P2P onboarding option, **P2P Ağ & Seed Merkezi** (`p2p_view.js`), `P2P`/`Sunucu` repo badges, pull conflict / dirty-worktree recovery hints, and Zero-Trust `Equivocation` quarantine banner with Admin revoke action.

- [ ] **Step 1: Extend `tests/ui_static_audit.rs` (49-command 1:1 parity + `p2p_view.js` XSS/CSP checks) and `tests/desktop_backend.rs` (serverless P2P onboarding, loopback sync between two `DesktopBackend`s, `AppState::shutdown()` closing both `DesktopApprovalBridge` & `P2pNode`)**
- [ ] **Step 2: Run `cargo test -p ng-desktop` (Expected: FAIL)**
- [ ] **Step 3: Implement `DesktopBackend` P2P routing, `tauri_commands.rs`, `main.rs`, and `ui/` P2P views**
- [ ] **Step 4: Run full workspace verification & build both native binaries**

```powershell
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p ng-desktop
cargo build -p ng-seed
```
Expected: ALL FIVE commands exit `0` with 0 warnings, and both `target/debug/ng-desktop.exe` and `target/debug/ng-seed.exe` build cleanly!

- [ ] **Step 5: Commit (`feat(ng-desktop): add serverless P2P mode, embedded Iroh node and P2P/Seed Hub UI`)**
