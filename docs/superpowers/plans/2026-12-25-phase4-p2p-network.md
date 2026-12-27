# Netground Phase 4 (4A / 4B / 4C / 4D) — Decentralized PQC P2P Network Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Prerequisite:** [Phase 3.1 Safety, Privacy & Migration Plan](./2026-12-25-phase3-1-safety-and-privacy.md) — **COMPLETE on `main` (`6155407`)** (safe non-destructive `pull`/`checkout` + `restore_worktree_to_commit`, true orphan `FreshBaseline`, versioned `repo.bin` v1/v2 with `RepoSyncMode`, `init_identity_local`, `load_or_create_p2p_node_seed`, and remote HTTPS enforcement).

**Licensing Boundary:** Core P2P crate `crates/ng-p2p` uses `Apache-2.0`; product binaries `crates/ng-seed` and `apps/ng-desktop` follow `FSL-1.1-Apache-2.0` (source-available, self-host free, anti-SaaS-clone; Pro/Managed Cloud & `license.nglic` belong strictly to Phase 5 after closed beta).

**Goal:** Deliver the decentralized P2P layer of Netground's post-quantum end-to-end encrypted software development platform in three clean sub-phases — **4A** (peer-to-peer `ng-p2p` over `iroh 1.7` ML-KEM QUIC), **4B** (blind VPS `ng-seed` daemon + multi-author `.ngbak` v2 + CLI P2P commands), and **4C** (`ng-desktop` serverless P2P onboarding, multi-author branch/diff & Network/Seed/Quarantine Hub UI) — with zero blockchain/token/license bloat and zero breaking changes to Server mode.

**Architecture:** Adds an additive per-device `(author_pubkey_hash, device_id)` P2P replication stack alongside existing `Server` mode. Blobs are addressed by `ciphertext_hash` so independent random-nonce encryptions of identical plaintext never collide, transferred in bounded paginated `SignedBlobBatch` pages (`MAX_BLOBS_PER_PAGE = 8`, `MAX_BLOB_RPC_BYTES = 12 MiB`, cleanly accommodating `1 MiB` plaintext chunks + AEAD + ML-DSA-65 sigs), guarded by `epoch0_hash` clone pinning, `StaleEpoch` revocation enforcement, and propagated per-device `EquivocationProof` quarantine with Admin revocation resolution.

**Tech Stack:** Rust (2021 edition, MSRV 1.95), `iroh = "1.7.0"` (default `tls-ring-ml-kem`), `iroh-gossip = "0.103.0"`, `sqlx = "0.9"` (SQLite), `postcard`, `blake3`, `base64`, existing workspace crates (`ng-crypto`, `ng-vcs`, `ng-social`, `ng-sync`, `ng-core`, `ng-cli`, `apps/ng-desktop`).

**Spec:** [docs/superpowers/specs/2026-12-25-netground-p2p-phase4-design.md](../specs/2026-12-25-netground-p2p-phase4-design.md)

**Current continuation (2026-12-26):** Tasks 1–7 are complete at `e16a23b`; Task 8 is complete and Task 9 is next in Sub-Phase 4D, the product-wide usability and closed-beta gate. Task 7 remains historical; the new UX direction applies across the entire desktop app.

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

> 4A implemented on local branch 2026-12-25-phase4a-p2p through c3f734b. Tests use loopback only. CLI and seed remain in 4B. The journal uses per-record digests and signed blob pages instead of separate RPCs per record kind. Each conflict statement reserves half the control frame to fit both sides of a proof.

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

- [x] **Step 1: Write failing tests in `crates/ng-p2p/tests/protocol_and_verify.rs`**
- [x] **Step 2: Run `cargo test -p ng-p2p --test protocol_and_verify` (Expected: FAIL)**
- [x] **Step 3: Implement `crates/ng-p2p/src/{error,protocol,verify,policy,lib}.rs`**
- [x] **Step 4: Run `cargo test -p ng-p2p --test protocol_and_verify` (Expected: PASS)**
- [x] **Step 5: Commit (`feat(ng-p2p): add P2P wire protocol, per-device envelopes, blind verifier and pinning policy`)**

---

### Task 2 (4A): `ng-p2p` Per-Device SQLite & `ciphertext_hash` Encrypted Blob Store (`crates/ng-p2p/src/store.rs`)

**Files:**
- Create: `crates/ng-p2p/src/store.rs`
- Modify: `crates/ng-p2p/src/lib.rs`
- Create: `crates/ng-p2p/tests/store_ops.rs`

**Interfaces:**
- Produces: `P2pRepoStore` (SQLite WAL + `<data_dir>/p2p-blobs/<repo_id>/<hex_ciphertext_hash>.bin`), `PeerRegistry` (`<data_dir>/p2p_peers.json`), per-device manifest/social chains keyed by `(repo_id, author_pubkey_hash, device_id, seq)`, idempotent `(repo_id, blob_id)` lookup allowing independent random-nonce ciphertexts from valid members without false conflicts, per-device quarantine table + Admin `epoch + 1` revocation resolution, and `PinningPolicy` byte/repo quota accounting.

- [x] **Step 1: Write failing tests in `crates/ng-p2p/tests/store_ops.rs` (incl. two peers encrypting identical plaintext with different random nonces, same-user two devices vs single-device equivocation, stale epoch, quota)**
- [x] **Step 2: Run `cargo test -p ng-p2p --test store_ops` (Expected: FAIL)**
- [x] **Step 3: Implement `crates/ng-p2p/src/store.rs`**
- [x] **Step 4: Run `cargo test -p ng-p2p --test store_ops` (Expected: PASS)**
- [x] **Step 5: Commit (`feat(ng-p2p): implement per-device P2pRepoStore with ciphertext_hash blobs and quarantine`)**

---

### Task 3 (4A): `ng-p2p` `iroh 1.7` ML-KEM QUIC + `iroh-gossip` Live Node & Paginated Anti-Entropy Sync (`crates/ng-p2p/src/node.rs`)

**Files:**
- Create: `crates/ng-p2p/src/node.rs`
- Modify: `crates/ng-p2p/src/lib.rs`
- Create: `crates/ng-p2p/tests/p2p_sync_live.rs`

**Interfaces:**
- Produces: `P2pNodeConfig`, `P2pEvent`, `P2pNode` (`start`, `node_id`, `ticket`, `subscribe_events`, `join_repo_topic`, `broadcast_announcement`, `sync_repo_with_peer`, `push_to_peer` with automatic `MAX_BLOBS_PER_PAGE = 8` pagination, `shutdown`).

- [x] **Step 1: Write failing loopback tests in `crates/ng-p2p/tests/p2p_sync_live.rs` (incl. multi-page `> 2.5 MiB` encrypted blob push/fetch, live gossip delivery, equivocation sync, oversized control frame rejection)**
- [x] **Step 2: Run `cargo test -p ng-p2p --test p2p_sync_live` (Expected: FAIL)**
- [x] **Step 3: Implement `crates/ng-p2p/src/node.rs`**
- [x] **Step 4: Run `cargo test -p ng-p2p --test p2p_sync_live` (Expected: PASS)**
- [x] **Step 5: Commit (`feat(ng-p2p): implement iroh 1.7 ML-KEM QUIC P2pNode, gossip and paginated sync`)**

---

### Task 4 (4A): `ng-p2p` High-Level `P2pClient` & Two-Developer E2E Collaboration (`crates/ng-p2p/src/client.rs`)

**Files:**
- Create: `crates/ng-p2p/src/client.rs`
- Modify: `crates/ng-p2p/src/lib.rs`
- Create: `crates/ng-p2p/tests/e2e_p2p_collab.rs`

**Interfaces:**
- Consumes: `P2pNode`, `P2pRepoStore`, `PeerRegistry`, Phase 3.1 `checkout_ref_safely` + `export_fresh_baseline_bundle` + versioned `repo.bin` v2 + `init_identity_local`.
- Produces: `P2pClient` (`init_repo`, `clone_repo` enforcing `epoch0_hash`, `push` with auto-sync & `StaleEpoch` re-seal, `fetch`, safe non-destructive `pull` under `refs/remotes/p2p/<short_author>-<short_device>/<branch>`, `send_social_event`, `read_feed`, `invite_member`, `revoke_member`, `update_repo_policy`).

- [x] **Step 1: Write failing E2E tests in `crates/ng-p2p/tests/e2e_p2p_collab.rs` (Alice ↔ Bob serverless concurrent offline commits + `"knk güncelledim"`, same-file independent encryption non-collision, spoofed `epoch0_hash` clone rejection, Mallory revocation `StaleEpoch` vs Bob offline re-seal, device equivocation quarantine + Admin revoke resolution)**
- [x] **Step 2: Run `cargo test -p ng-p2p --test e2e_p2p_collab` (Expected: FAIL)**
- [x] **Step 3: Implement `crates/ng-p2p/src/client.rs`**
- [x] **Step 4: Run `cargo test -p ng-p2p` (Expected: PASS)**
- [x] **Step 5: Commit (`feat(ng-p2p): implement P2pClient for serverless multi-device E2EE collaboration`)**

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

- [x] **Step 1: Write failing tests in `crates/ng-seed/tests/seed_e2e.rs` (Alice → blind `ng-seed` → offline Bob + zero-plaintext disk scan + allowlist/quota tests + `.ngbak` v2 offline restore) and `crates/ng-cli/tests/e2e_p2p_cli.rs`**
- [x] **Step 2: Run `cargo test -p ng-seed; cargo test -p ng-cli --test e2e_p2p_cli` (Expected: FAIL)**
- [x] **Step 3: Implement `ng-seed`, `.ngbak` v2 in `ng-core`/`ng-p2p`, and `ng-cli` P2P commands**
- [x] **Step 4: Run `cargo test -p ng-core; cargo test -p ng-p2p; cargo test -p ng-seed; cargo test -p ng-cli; cargo build -p ng-seed` (Expected: PASS)**
- [x] **Step 5: Commit (`feat(ng-seed,ng-core,ng-cli): add blind VPS seed daemon, multi-author .ngbak v2 and P2P CLI`)**

---

## Sub-Phase 4C — `ng-desktop` Full Platform Experience (Beginner / AI-First ↔ Expert Mode) & Closed Beta Readiness

### Task 6 (4C-1): `ng-desktop` Embedded `P2pNode`, Native Folder Picker, Project Templates, 1-Click MCP Auto-Setup & Undo/Time-Machine IPC (`apps/ng-desktop`)

> Implemented on 2026-12-26-phase4c-desktop. The end-to-end test uses two independent desktop backends and loopback QUIC. The 54 IPC entries pass the bridge and handler parity test. The MCP setup reports stdio and approval IPC separately. The current MCP stdio server requires a configured Server profile.

**Files:**
- Modify: `apps/ng-desktop/Cargo.toml` (add `ng-p2p` + native folder dialog support via pure-Rust `rfd` or Tauri `tauri-plugin-dialog` — zero Node.js!)
- Modify: `apps/ng-desktop/src/{backend.rs,tauri_commands.rs,main.rs}`
- Create: `apps/ng-desktop/src/mcp_installer.rs` (detect installed Claude / Codex / Antigravity config paths, create timestamped `.bak` backup, merge Netground MCP server entry atomically with zero data loss, and verify binary/IPC health!)
- Create: `apps/ng-desktop/src/templates.rs` (built-in offline starter templates: `Empty`, `WebStatic`, `RustApi` — pure Rust, zero network fetch)
- Modify: `apps/ng-desktop/tests/desktop_backend.rs`

**Interfaces:**
- Consumes: `ng-p2p` (`P2pNode`, `P2pClient`, `PeerRegistry`, `PeerTicketPayload`, `P2pEvent`, `EquivocationProof`), Phase 3.1 `restore_worktree_to_commit`, `ng-core` (`RepoSyncMode`, `init_identity_local`), `ng-mcp::generate_client_config`.
- Produces:
  - Dual-mode `DesktopBackend` routing per-repo operations cleanly by `RepoSyncMode` (`Server` vs `P2p`), plus embedded `P2pNode` forwarding `P2pEvent` into `netground://repo-signal` and shutting down cleanly in `AppState::shutdown()`.
  - New canonical Tauri commands (all heavy/disk/network work offloaded via `spawn_blocking` / async):
    - P2P Hub: `init_identity_p2p`, `init_repo_p2p`, `clone_repo_p2p`, `get_p2p_status`, `get_repo_p2p_ticket`, `add_p2p_peer`, `remove_p2p_peer`, `sync_p2p_repo`, `list_p2p_equivocations`
    - Beginner / Full-Integration UX: `pick_folder_dialog`, `create_project_from_template`, `detect_and_install_mcp_client` (1-click auto-config with `.bak` backup + live health probe), `restore_time_machine_commit` (1-click safe Undo via Phase 3.1 `restore_worktree_to_commit`), `get_ai_change_summary` (human-friendly changed-files summary for non-coders).

- [x] **Step 1: Add failing tests in `apps/ng-desktop/tests/desktop_backend.rs` (serverless P2P onboarding, loopback sync between two `DesktopBackend` instances, `AppState::shutdown()` closing both `DesktopApprovalBridge` & `P2pNode`, `mcp_installer` non-destructive JSON/TOML merge + `.bak` backup in `TempDir`, starter template creation, and 1-click Time Machine undo restoring broken AI edits safely)**
- [x] **Step 2: Run `cargo test -p ng-desktop --test desktop_backend` (Expected: FAIL)**
- [x] **Step 3: Implement `DesktopBackend` P2P routing, `mcp_installer.rs`, `templates.rs`, `tauri_commands.rs`, and `main.rs`**
- [x] **Step 4: Run `cargo test -p ng-desktop --test desktop_backend` (Expected: PASS)**
- [x] **Step 5: Commit (`feat(ng-desktop): add embedded P2pNode, 1-click MCP installer, templates and Time Machine IPC`)**

---

### Task 7 (4C-2): Dual-Mode UI (Basit Mod / Yeni Başlayan & AI-Öncelikli ↔ Uzman Modu), AI Safety Net, Visual Conflict Resolver & P2P Seed Hub (`apps/ng-desktop/ui`)

**Files:**
- Modify: `apps/ng-desktop/ui/styles/components.css`
- Modify: `apps/ng-desktop/ui/src/{bridge.js,state.js,icons.js,main.js}`
- Modify: `apps/ng-desktop/ui/src/views/{sidebar.js,code_view.js,mcp_ai_view.js}`
- Create: `apps/ng-desktop/ui/src/views/p2p_view.js`
- Create: `apps/ng-desktop/ui/src/views/time_machine_view.js`
- Modify: `apps/ng-desktop/tests/ui_static_audit.rs`

**Interfaces:**
- Consumes: All canonical commands in `bridge.js` (including Task 6's P2P, folder-picker, template, 1-click MCP auto-setup, AI change summary, and Time Machine undo commands).
- Produces (100% offline CSP `connect-src 'none'`, zero `innerHTML`/`eval`/external URLs/emojis, 1:1 JS↔Rust↔handler parity):
  - **Basit Mod ↔ Uzman Modu Toggle** (persisted cleanly in UI state, accessible from header & Settings):
    - **Basit Mod:** Human-language labels (*"Kaydet & Paylaş"*, *"Güncellemeleri Al"*, *"Zaman Makinesi (Geri Al)"*, *"Şifreli & Doğrulandı ✓"*, *"Arkadaşını Davet Et"*), native **"Klasör Seç..."** button in every path field, starter project template cards, and 1-click **"Claude / Codex / Antigravity'yi Otomatik Bağla"** wizard with live `"Bağlandı ✓"` indicator.
    - **Uzman Modu:** Full Git branches, commit hashes, unified/split diff, epoch/policy/CMT-4 inspector, detailed MCP grants table, and `Ctrl+K` command palette.
  - **AI Güvenlik Ağı & Zaman Makinesi (`time_machine_view.js`):** Plain-language summary cards of AI-modified files (*"3 dosya değişti, +42 / -8 satır"*) + **"Onayla & Paylaş"** / **"Beğenmedim — Önceki Çalışan Hâle Geri Al (1-Tık Undo)"**.
  - **Görsel Çakışma Çözücü:** Structured UI panel on `DirtyWorktree` / `NonFastForward` pull errors with 3 clear choices (*"Önce Benimkileri Kaydet"*, *"Farkları Karşılaştır"*, *"Güvenli Geri Al"*).
  - **P2P Ağ & Seed Merkezi (`p2p_view.js`):** Serverless P2P onboarding option, 1-click Copy Node Ticket & Repo Invite Ticket (`epoch0_hash`-pinned), Peer/VPS Seed manager, live sync status, and Zero-Trust `Equivocation` quarantine banner with Admin revoke action.

- [x] **Step 1: Extend `apps/ng-desktop/tests/ui_static_audit.rs` to audit `p2p_view.js` + `time_machine_view.js` (XSS/CSP/external-URL/emoji checks) and assert 1:1 command & argument parity across ALL 54 canonical commands (`bridge.js` ↔ `tauri_commands.rs` ↔ `main.rs`)**
- [x] **Step 2: Run `cargo test -p ng-desktop --test ui_static_audit` (Expected: FAIL)**
- [x] **Step 3: Implement Dual-Mode UI, 1-Click MCP Wizard, Native Folder Picker buttons, Time Machine / AI Safety Net, Visual Conflict Resolver, and P2P Seed Hub**
- [x] **Step 4: Run full workspace verification & build both native binaries**

```powershell
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p ng-desktop
cargo build -p ng-seed
```
Expected: ALL FIVE commands exit `0` with 0 warnings, and both `target/debug/ng-desktop.exe` and `target/debug/ng-seed.exe` build cleanly!

- [x] **Step 5: Commit (`feat(ng-desktop): add Beginner/Expert dual-mode UI, 1-click MCP wizard, Time Machine and P2P Hub`)**

---

## Sub-Phase 4D — Product-wide UX Simplification & Closed Beta Gate (NEXT)

**Status (2026-12-26):** Tasks 1–7 are completed; Task 7 landed on `2026-12-26-phase4c-desktop` at `e16a23b`. 250 workspace tests passed; the real Windows app opened successfully. Task 8 is complete. Tasks 9–12 are pending. This section supersedes the mode-specific UX requirements of Task 7 for future work, without undoing its functional implementation.

**Product direction:** Discord-like learnability, not a Discord clone. One coherent everyday interface for all skill levels, including experienced developers. Prioritize what the person wants to do, not the protocol used to do it. Retain the full existing capabilities and expose technical details progressively in context. The existing Simple/Expert switch may become a persisted "Show technical details" preference; it must never be necessary to switch modes to perform normal work or resolve an error. Use the original Netground visual identity and existing Tauri/Rust architecture. No new networking, billing or cryptography stack for this phase.

**Shared acceptance rules:**
- Default navigation: named workspaces/projects, channels/activity, files/changes, members, settings. The center is the task at hand; right-hand members/details are optional, never a permanent cryptography dashboard. Descriptive labels on primary actions, icon tooltips and accessible labels; avoid multiple competing primary buttons.
- Everyday words in both detail densities: use "Project", "Share changes", "Get updates", "History", "Invite", "Connect AI", "Backup and restore" (natural Turkish equivalents in the existing TR UI). Git/P2P/MCP/seed/epoch/hash/raw errors remain accessible under Details or relevant advanced settings; role/permission and destructive-action warnings must stay visible.
- Every flow has a clear empty/loading/success/error/offline state, next action and recoverable input. Never display synced, verified, connected or backed-up unless the real backend confirmed that particular state; local saved and remotely shared are separate states.
- Never weaken role checks, explicit AI grants, human approval, invite trust verification, history-sharing policy, rollback/dirty-tree safeguards, encryption, or existing Server/P2P compatibility. Never auto-approve, auto-share, silently overwrite or auto-reconfigure user software. No new cloud accounts, automatic third-party requests or telemetry.
- Consistent light/dark/system appearance if implemented using existing local settings; keyboard navigation, logical focus, accessible labels, AA text contrast, reduced motion; at 1024×768, 1280×720 and 1920×1080 plus Windows 125/150% scaling, no clipped critical action or unintended horizontal page scroll. Preserve syntax highlighting and readable code at user zoom. Avoid generic card dashboards, decorative badges, gradients and copycat branding.

### Task 8 (4D-1): Shared application shell, language and navigation

**Files:** `apps/ng-desktop/ui/index.html`, `ui/src/{main.js,state.js,icons.js,command_palette.js}`, `ui/src/views/{sidebar.js,inspector.js}`, `ui/styles/{tokens.css,layout.css,components.css}`, `apps/ng-desktop/tests/ui_static_audit.rs` (paths under desktop unless otherwise noted).
- [x] Add failing UI regression checks for default navigation and shared everyday labels in both detail preferences, stable selected workspace and optional inspector; retain existing safety/IPC audits.
- [x] Redesign the workspace rail, project/channel sidebar, header and context panel as one consistent shell. Place important navigation where users expect it; persist local workspace, panel and technical-detail preferences compatibly. Provide quick search, predictable back/close, unread/activity indicators only when actual available state supports them.
- [x] Centralize visible copy/status and reusable accessible UI primitives as needed; preserve existing bridge signatures. Remove raw protocol terms from everyday surfaces, not from underlying data.
- [x] Verify both density settings show the same everyday actions, keyboard-only navigation, layout at the specified browser viewport sizes and simulated scaled sizes, empty and disconnected states. Run desktop static/backend tests and commit.

**Evidence:** 3 expected failing shell regressions before implementation, then 14 static audits and 13 desktop backend tests passed. Edge with a fixture IPC exercised keyboard search and panel close, project selection and preference persistence, an empty disconnected preview, 1024×768, 1280×720, 1920×1080 and four smaller viewport sizes. Native Windows scaling remains part of Task 12.

### Task 9 (4D-2): First launch, projects, invitations and team communication

**Files:** `ui/src/main.js` (onboarding/create-or-clone flows), `ui/src/views/{sidebar.js,chat_view.js,p2p_view.js}`, `ui/src/{state.js,bridge.js}` only where needed; existing desktop backend tests.
- [ ] Test a fresh isolated profile, existing profile, no network, invalid invitation, cancelled folder selection and insufficient permission before changes.
- [x] Replace technical onboarding with short guided steps: name/identity, Create project / Join project / Open existing project, folder picker, summary of local vs shared state. Explain recovery kit without silently skipping it. Recommend a supported personal/team connection path; keep server address, seed, node ticket and policy in contextual advanced settings. Do not promise a one-click join if admin membership or verification is still required.
- [x] Surface Invite from the project/member context; guide users through the actual supported identity exchange, admin verification and admission workflow. A copied ticket is not access. Provide truthful pending/connected/cannot-connect statuses and safe retry. Do not share past history by default when policy forbids it.
- [x] Make team chat/activity primary, with readable timestamps, sender identity, message input, update cards and simple open-change actions; never claim a sender is online or a message delivered without evidence. Keep room/project context during navigation and errors.
- [x] Run desktop tests and actual fresh-profile native Windows flow; record click counts and screenshots; commit. No external accounts or agent configs used in smoke tests.

**Evidence:** Windows WebView2 and the real desktop backend passed first launch with an isolated in-memory vault, invalid invite, native folder-picker cancellation, project creation, local chat, reload and reopen. First project takes two action clicks with a typed path, plus the name/path fields. Setup and chat screenshots are in the local progress folder. Desktop backend read-only checks passed. The earlier full pre-change scenario matrix and a physically disconnected device were not verified. Native startup exposed a CSP block on Tauri IPC. The CSP now allows only `ipc:` and `http://ipc.localhost` for connections, checked by an exact-match audit.

### Task 10 (4D-3): Files, change sharing, history and conflict recovery

**Files:** `ui/src/views/{code_view.js,time_machine_view.js,inspector.js}`, `ui/src/main.js` (commit/push and conflict flows), `ui/src/state.js`, desktop backend and UI tests.
- [x] Reproduce dirty worktree, divergent branches, offline publish, partial sync and cancelled restore; use isolated temporary repos to assert file contents are preserved.
- [x] Make Files / Changes / History the everyday workflow: show local changes in useful groups, one clear "Save changes" / explicit "Share with team" flow, previews and human-readable history. Show advanced branch and diff controls on demand. Do not collapse local save and remote publication into a misleading success state.
- [x] Turn error resolution into clear choices: keep local work, compare, or safely restore; preview what changes, explain impact before confirmation and preserve unsaved work. Show recovery/backup where appropriate. Restore does not publish automatically.
- [x] Verify new/existing project, share/get updates, offline recovery, preserve local changes, Time Machine preview and confirmed restore; run relevant Rust and UI regressions, then commit.

**Evidence:** 14 desktop backend tests and 16 static UI audits passed. The isolated Windows WebView2 run passed local save, explicit share, retaining later edits, preview, and cancelling or confirming restore. The isolated core test covered dirty and divergent histories without changing worktree files. The saved-version integration test checks stale selection and verifies the local-only save writes no publication manifest. Browser IPC fixtures covered offline and partial sharing, retained message input, and partial update feedback. The two-device offline gate remains in Task 12.

### Task 11 (4D-4): AI connections, permissions, security, backup and settings

**Files:** `ui/src/views/{mcp_ai_view.js,vault_security_view.js,p2p_view.js,inspector.js}`, `ui/src/{approval_modal.js,security_popover.js,main.js}`, existing backend/IPC tests.
- [ ] Add regressions for denied scope, missing client, failed/partial connection, revoked peer, expired approval and cancelled backup/restore; assert no automatic grant or configuration write.
- [x] Present AI integrations as client cards with Connect / Review permissions / Disconnect and meaningful setup status. Explain side effects and backup path before installing; distinguish installed configuration, live IPC probe and actual client availability. If a mode is unsupported (including current stdio Server-profile constraint), explain it rather than imply success.
- [x] Present human approval in ordinary language: who/which project, specific action, files or data affected, risk, Allow once / Deny where supported. No blanket grant by default. Offer exact technical details and audit log separately.
- [x] Put networking, security proofs, device management, backup, recovery kit, appearance and developer tools in categories under appropriate project settings; prominently surface security failures, access removal and incomplete backups. Never expose recovery secrets/keys in logs, clipboard by default or screenshots.
- [x] Test safe config fixture install/rollback, approval gates, revoked access, archive validation and restore using temporary profiles. Verify ordinary settings and advanced details remain discoverable; run desktop tests and commit.

**Evidence:** Five MCP tests passed, including preserving unrelated configuration edits on disconnect, rejecting a modified entry, and rejecting late approval after expiry. Desktop backend and browser fixtures exercised denied approval, missing and partially connected clients, unsupported P2P setup, cancellation without writing or granting access, and restore from a profile with no selected project. Config writes are confined to the detected client path. Disconnect backs up the current config and removes the generated entry only when it still matches. Live third-party application availability is reported as unverified.

### Task 12 (4D-5): First-use usability, real network and release readiness

Include Tasks 13–16 in the candidate review. Keep the Windows installer evidence below as validation of the earlier build.

- [ ] Conduct a no-instructions first-use session with at least 3 representative people (new AI-assisted developer, casual collaborator, experienced developer). Each should independently create/open or join a project, locate chat and files, share/receive changes, locate history and initiate a safe recovery, and find AI settings. Target all core steps completed without terminal commands or needing to switch to a different mode, at least 90% overall task completion and no critical errors. Record help requests, failed steps, time-to-first-project (target ≤2 minutes excluding network/admin delays) and iterate; targets are acceptance criteria, not measured results.
- [ ] Test real Windows builds with two independent physical devices and accounts on same LAN and different networks; direct/relay/seed path where available, invite verification, encrypted chat, bidirectional changes, offline/reconnect, concurrent changes, revocation and recovery. Record environment and results, no production personal data or unapproved external infrastructure. If a device or network is absent, mark this gate pending; loopback alone does not pass it.
- [ ] Review permission boundaries, threat/failure scenarios, CSP/IPC parity, file-loss prevention, truthful labels, accessibility and performance on the supported Windows sizes; verify backup v1/v2 compatibility and clean-data startup/upgrade. Keep security findings explicit, not marketing claims.
- [ ] Run `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo build -p ng-desktop`, `cargo build -p ng-seed`. Verify a clean install/uninstall and candidate package using isolated user data; document setup, known limitations and test evidence.
- [ ] Only after all release gates pass, prepare closed-beta candidate and review merging to main. No public source, binary distribution, payment, or production rollout without the owner's separate decision. Phase 5 commercial work remains after closed beta.

#### Local validation on Windows

`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo build -p ng-desktop` and `cargo build -p ng-seed` passed on `8c5d06b`. The workspace suite passed 258 tests, including offline peer handling, revoked access, approval expiry, stale publication selection, file-preserving restore, and v1 cold-backup and v2 offline recovery coverage. The CSP audit checks the only two allowed IPC connection sources. The browser viewport and keyboard checks and the isolated native flows are recorded under Tasks 8–11.

#### Original installer smoke test

Tauri CLI 2.13.1 built a private unsigned x64 NSIS debug bundle. In Windows Sandbox with networking disabled, the default download-on-demand WebView2 setup left the app unable to start. Microsoft's standalone installer also exited with `0x80040902` in that guest. The diagnostic rerun staged a known working WebView2 runtime inside the guest using `WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`. With that prerequisite, clean install, first launch and uninstall passed. The same-version update from debug build `e16a23b` to `8c5d06b` replaced the desktop binary, launched the updated app and preserved a file in the isolated data directory. Uninstall after the update passed when the test waited for file removal. An upgrade from a released package with a populated profile and first launch on a machine without a registered or explicitly provided WebView2 runtime remain unverified. See [Microsoft's WebView2 deployment documentation](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution).

#### Offline Windows installer and quality review, 2026-12-27

- [x] Reproduce the download dependency and guard against regression. The new packaging test failed on the original configuration. The base Windows configuration now embeds the Evergreen offline installer. The tested x64 NSIS build uses `tauri.offline.conf.json` to ship a private Fixed Version WebView2 159.0.4402.78 runtime. Use the [offline build instructions](../../../README.md). The fixed runtime must be refreshed with application updates. The preparation script pins the Microsoft archive by SHA-256 and rejected a mismatched input before extraction.
- [x] Install on a fresh Windows Sandbox with networking and clipboard sharing disabled. The WebView2 loader returned `0x80070002` before installation and the test supplied no runtime override. The unsigned debug installer was 459,155,988 bytes. The app launched from a path containing spaces and ran `gen/WebView2/msedgewebview2.exe` under the install directory. Windows UI Automation located the profile creation control and a screenshot confirmed the rendered Turkish welcome screen. Normal close and uninstall passed, including removal of the bundled executable.
- [x] Run the full local quality checks on `340667d`. All 259 workspace tests passed with the lockfile, along with formatting, strict workspace Clippy, desktop and seed builds, 17 JavaScript syntax checks, seven browser viewport sizes, keyboard navigation, preference persistence, offline and partial sync feedback, approval denial and cancelled backup/restore fixtures.
- [x] Exercise the installed desktop offline with a fresh guest account and the production credential store. Windows UI Automation verified creation of a local identity and project, the project metadata file, local chat persistence across reload, saving a file and explicitly preparing it for sharing. The app correctly left team delivery unconfirmed. Browser debugging over guest loopback failed to connect, so these checks used the accessible Windows controls.

- [x] Verify recovery in the installed app on a fresh offline guest. Save two file versions, add unsaved edits, preview recovery, cancel and check the edits on disk. Confirm recovery and verify that the first file contents return. Both file checks passed.

One immediate uninstall after project use failed its 30-second removal check. The full rerun passed after waiting for WebView2 child processes to exit before uninstalling. Local evidence is in the project progress directory under `package-smoke/offline-results` (including `run.log`, `startup.png`, `uia2.log` and `restore.log`) and `offline-workspace.log`.

#### Immediate uninstall and Windows console follow-up (2026-12-27)

- [x] Reproduce the race on the previous unsigned offline package. Hold the installed `msedgewebview2.exe` open with read-only sharing for four seconds after starting silent uninstall. The launcher returned zero but the browser executable remained. The previous debug desktop used PE subsystem 3 and had one console child (`before-lock.log`).
- [x] Add an offline NSIS pre-uninstall check for the desktop, browser and `msedge.dll`. Keep Tauri's running-app check and allow up to 150 retries at 100 ms intervals across the three images before aborting. Retain Tauri's per-file cleanup. Build the desktop as a Windows GUI executable in both profiles. Desktop tests, the 18-test static audit including the PE header check, formatting and strict workspace Clippy passed.
- [x] Repeat the four-second lock on the new x64 unsigned debug package. A separate guest check confirmed the installation directory and processes were gone. The first test script stalled enumerating an absent directory and did not record the launcher exit code. Subsequent runs check directory existence first (`close-lock.log`, `inspection.txt`).

- [x] Run three more fresh Windows Sandbox sessions with networking and clipboard disabled and no installed WebView2 (`0x80070002`). Install in a path containing spaces, launch the bundled runtime, create an identity and project, reload chat, save twice, prepare sharing locally and cancel then confirm recovery. Request a normal window close and immediately launch `uninstall.exe /S` without waiting for any process. All three runs used PE subsystem 2 with no direct console children. The following times measure launch after the close request, not total removal time.

| Local evidence | Launcher started within | App / launcher exit codes | Files left | Project file |
| --- | ---: | --- | ---: | --- |
| `close-use1.log` | 116 ms | 0 / 0 | 0 | Preserved |
| `close-use2.log` | 81 ms | 0 / 0 | 0 | Preserved |
| `close-use3.log` | 99 ms | 0 / 0 | 0 | Preserved |

All three install directories were gone. The tested NSIS package SHA-256 was `D91EB4C250FDA82F363AE2C69DF71E42EF7933958E106E517C12E2AF4F924603`. The separate Evergreen configuration, signed release build and upgrade with a populated profile still need validation.

- [x] Hold the browser lock for 23 seconds in a further fresh guest. The first uninstall stopped with the app, runtime and uninstaller intact. Retry while still locked and release the handle four seconds into the retry. The launcher exited with zero and the install directory disappeared (`close-timeout.log`).

#### Pending beta gates

Three representative first-use participants and two physical Windows devices on separate networks are currently unavailable. First-use success rates, direct/relay/seed behavior across devices, native 125%/150% scaling and hardware performance, and live third-party AI client connections remain unmeasured. A signed candidate and merge review remain pending.

### Task 13 (4D-6): Member profiles and project usernames

**Files:** `crates/ng-core/src/{lib,store,backup}.rs`, `apps/ng-desktop/src/{backend,tauri_commands,main}.rs`, roster and chat views under `apps/ng-desktop/ui/src/views/`.

- [x] Add the project-scoped member reference tag, based on the project ID and the verified member identity. Verify that two independent clients see the same tag for the same project member. Expose search and copy in the roster.
- [x] Store the current member's profile draft locally, scoped to the project and the verified identity. Validate the requested username and display name in the backend. Show the draft status with visible labels and inline validation in the roster.
- [x] Add a display name, a project-scoped `@username` and a stable project-scoped member tag. For example, two people can both display “Deniz” and have distinct handles and member tags. The member tag is a read-only reference on the member card and survives renames. Bind all three fields to the existing verified member identity. Keep invitations and verification tied to that identity.
- [x] Store the profile fields separately from the signed membership record. Validate usernames in the backend using 3–32 ASCII letters, digits or underscores, with lowercase comparison and no leading `@` in storage. Use a project registry with an authoritative claim decision tied to existing project administrators, including in P2P. While offline or awaiting confirmation, show local changes as pending and keep the last confirmed username active. Concurrent claims at the registered publisher resolve to at most one confirmed owner. Handle conflicts without changing membership, message attribution or access.
- [x] Preserve existing accounts, messages and invites. Use the existing name or safe identity fallback for older records. Members can choose a username without recreating their profile. Add field labels and inline conflict feedback. Show the display name in chat, and the username and copyable member tag in the member card and member search.
- [x] Test duplicate display names, case-insensitive collisions, simultaneous claims from two clients, offline status, renames, older profiles and backup restore. Confirm chat and invite attribution across a rename. Run targeted core and desktop tests and record results.

**Checkpoint:** Server and P2P projects can exchange signed request and confirmation codes from **Profile approval**. The registered publisher serializes claims on disk. A signed handover changes the one eligible publishing device to another active administrator device. Approvals are bound to the project, verified membership epoch and prior revision. Clients preserve their last accepted revision on fork, rollback or invalid input. Keep the current publisher’s registry state when replacing a machine and transfer approval before removing the publisher from the project. A copied or rolled-back publisher directory can sign a conflicting branch. A fresh client needs a current registry copy from a trusted project administrator.

**Evidence for the local slice:** 44 desktop tests passed, including the 59-command IPC parity audit and the two-user integration test for shared member tags, local draft isolation and username normalization. The browser fixture passed member search, inline validation and saving after a rejected draft. Desktop Clippy and formatting passed.

**Evidence for signed confirmation:** One core integration test used two independent identities and concurrent claims for `Deniz` and `DENIZ`. Exactly one confirmation succeeded and both clients converged after import. The test covered offline collision feedback from the last accepted registry, rename, replay, tampering, fork rejection, cross-project isolation, fresh import and handover to an active administrator device. It also verified that a demoted publisher could no longer approve names. All 14 desktop backend tests, 18 static UI audits with 60 commands, and 7 legacy-state tests passed. The Server and loopback P2P tests confirmed that a rename preserves the member tag, invite and signed chat author ID. The browser fixture passed pending status, conflict feedback and search by confirmed username. Targeted Clippy and formatting passed.

**Automatic delivery and recovery:** Regular Server and P2P sync carries encrypted, signed requests and confirmed profiles. The registered publisher processes requests when it syncs. The roster keeps the last confirmation while a change is pending. Manual signed codes remain available. A pending request from a prior membership epoch can be sent again from the draft. Server and P2P `.ngbak` archives retain confirmed profiles, and current builds still read earlier archives. Restore profile-bearing archives with a current build. Drafts and queued requests stay outside the archive.

**Integration evidence:** Desktop backend 14/14, static UI 18/18 and all 65 core, P2P, server and sync tests passed, along with strict Clippy for the changed crates. The Server and loopback P2P scenarios use separate identities, confirm one owner after a case-insensitive conflict, and propagate renames through normal sync. Both restore confirmed profiles from `.ngbak` into a separate data directory, reject modified archives without creating the destination, and preserve invite data, member tags and signed chat attribution across a rename. Physical tests are deferred.

### Task 14 (4D-7): Project roles and read/edit permissions

**Files:** membership checks in `crates/ng-core/src/lib.rs`, role checks in the relevant sync/social paths, `apps/ng-desktop/src/{backend,tauri_commands,main}.rs`, and the project member settings. Review current `Role::{Admin,Member,ReadOnly}` and its persisted and wire representations in `crates/ng-crypto/src/membership.rs` before implementation.

| Project role shown in the UI | Read authorized project data | Publish project edits | Moderate team chat | Manage access and project security |
| --- | --- | --- | --- | --- |
| Administrator | Yes | Yes | Yes | Yes |
| Moderator | Yes | Yes | Yes | No |
| Member | Yes | Yes | Own messages under existing rules | No |
| Read-only member | Yes | No | No | No |

- [ ] Treat these roles as project-level presets. “Can view” and “Can edit” describe access to shared project content. Preserve existing history rules and local editing behavior. Moderator authority covers explicitly supported chat moderation operations only. Specify each operation and its effect before exposing it. Keep member admission, removal, role assignment and security policy changes under the existing administrator checks.
- [ ] Enforce permissions in the backend and at remote acceptance, including requests from older clients, CLI and AI where applicable. Preserve all existing approval checks. Map existing roles to their equivalents and keep existing epoch and backup data readable. Gate moderator actions on version compatibility and confirmed authorization. Refuse unsupported changes with a clear status. Prevent removal or demotion of the last administrator.
- [ ] Show the role and its effective permissions under **Access** in Member settings. Preview the effect of a role change, record successful changes in the audit trail, and show pending or failed updates explicitly. Granting and revoking access follow the existing membership and history policy.
- [ ] Test each allowed and denied action, forged UI state, direct calls, stale or revoked membership and role upgrades/downgrades across Server and P2P paths that support the change. Verify that older clients do not gain unintended access and that a moderator cannot assign roles.

**Role-change checkpoint:** Administrator, Member, and Read-only assignments use the existing signed membership transition, strict human approval flow and current history policy. The roster shows editing access directly. **Access** previews the selected role and shows the most recent change from the signed membership history. The Edge fixture passed keyboard disclosure, permission preview, failed save and retry, and the updated role and history after saving.

**Role-change evidence:** Desktop backend 14/14 and static UI 18/18 passed, including 61 bridge commands. Server and loopback P2P tests rejected direct self-promotion and demotion of the last administrator. Downgrading a member preserved chat reading, the verified profile and tag, and removed chat posting. Upgrading the member restored posting. Repeating the same assignment preserved the epoch. Strict targeted Clippy and formatting passed.

**Moderation scope:** Administrators and authorized moderators may hide a specific chat message and undo a hide. A hide changes chat visibility while retaining the original signed event and author. Moderator authorization, version compatibility and synchronization of these actions remain open. Access administration stays with administrators.

### Task 15 (4D-8): Custom project task labels

**Files:** `crates/ng-core/src/{lib,store,backup}.rs`, `apps/ng-desktop/src/{backend,tauri_commands,main}.rs`, and the roster and project settings UI.

- [ ] Store a project label catalog and assignments separately from member profiles and role grants. Allow several labels per member, such as Backend, Frontend and Designer. Start with administrator-managed creation, assignment, rename and removal. Use stable label IDs so a rename preserves assignments.
- [ ] Provide a separate **Task labels** control. Show labeled chips in the roster and support filtering by label. Keep the controls keyboard accessible and use text alongside color. The roster must still show the member's security role independently.
- [ ] Keep labels out of permission evaluation. Renaming, assigning and removing a label must leave effective permissions and membership unchanged. Reject unauthorized edits to the label catalog and assignments.
- [ ] Test multiple labels, duplicate label names within a project, rename and deletion, persistence and backup restore. Verify that a label called “Administrator” grants zero permissions, including when assigned to a read-only member.

### Task 16 (4D-9): Membership workflow acceptance

- [ ] Run the profile, invite, role-change and label workflows across two isolated identities and an upgraded existing project. Verify that chat, sharing, sync, recovery and existing AI restrictions still work. Check offline changes, reconnect and a restored profile.
- [ ] Use the existing Netground UI components. Verify that name fields have visible labels, member cards are usable by keyboard, and users can identify who can edit without opening technical details. Record automated and Sandbox evidence in Task 12. Physical-device and first-use sessions remain pending until participants and devices are available.
