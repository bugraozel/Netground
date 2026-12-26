# Netground Phase 1 (Core, Hybrid PQC, Zero-Knowledge Server & CLI) Implementation Plan

> Tamamlandı. Kutular, main dalındaki teslim edilen kapsamı geriye dönük gösterir. Geçmişteki test çalıştırma sırasının kaydı değildir.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the working, end-to-end tested Phase 1 MVP of Netground in Rust: Hybrid Post-Quantum E2EE cryptography, Git-compatible encrypted sync, `"knk güncelledim"` encrypted team feed, single-binary Zero-Knowledge server, `.ngbak` cold backups, and the `ng` CLI.

**Architecture:** A Cargo workspace of 7 focused crates (`ng-crypto`, `ng-vcs`, `ng-social`, `ng-sync`, `ng-core`, `ng-server`, `ng-cli`) sharing a strict zero-knowledge boundary where all encryption, PQC signing, and Git object packing happen client-side. Code (`VCS_REK_e`) and team social feed (`SOCIAL_REK_e`) use separated epoch key chains so repo admins control historical access per invite, while `SyncTransport` abstracts server transport for future Phase 4 P2P backup nodes.

**Tech Stack:** Rust (2021 edition), `ml-kem` (FIPS 203 ML-KEM-768), `ml-dsa` (FIPS 204 ML-DSA-65), `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305` (XChaCha20-Poly1305), `blake3`, `argon2`, `gix` (gitoxide), `axum`, `sqlx` (SQLite), `keyring`, `clap`, `tokio`, `postcard`/`serde`.

**Spec:** [docs/superpowers/specs/2026-12-24-netground-design.md](../../specs/2026-12-24-netground-design.md)

**Scope Decomposition Note:** Per the spec's 4-phase roadmap, this plan delivers **Phase 1** as a complete, working, independently testable system. Subsequent phases will each get their own plan built directly on these locked crate interfaces:
- **Plan 2 (Phase 2):** `crates/ng-mcp` (local stdio/localhost MCP server, 4-tier policy engine, Claude/Codex/Antigravity auto-config, local audit log).
- **Plan 3 (Phase 3):** `apps/ng-desktop` (Tauri 2 dedicated desktop app embedding `ng-core`, 5 core views, live approval modal, Review & Drafting AI panel).
- **Plan 4 (Phase 4):** `ng-vault` P2P backup node (`SyncTransport` implementation over `iroh`/QUIC), traffic padding, multi-device key sync, hardening.

## Global Constraints

- Pure-Rust workspace targeting Windows (primary), Linux, and macOS with zero C-library build requirements (`gix` instead of `libgit2`, pure-Rust `ml-kem`/`ml-dsa`, `sqlx` SQLite).
- Hybrid Post-Quantum Cryptography everywhere: `X25519 + ML-KEM-768` (combined via `BLAKE3` KDF context `"netground-v1-hybrid-kem"`) and `Ed25519 + ML-DSA-65` (BOTH signatures MUST verify).
- Symmetric AEAD: `XChaCha20-Poly1305` with 192-bit random nonces and mandatory AAD binding `(protocol_version, repo_id, epoch, object_type)`.
- Keyed deduplication only: `blob_id = BLAKE3_keyed(dedup_mac_key, plaintext_chunk)` — never raw plaintext hashing.
- Server Zero-Knowledge boundary: `ng-server` NEVER receives or persists plaintext repo names, descriptions, real user names, file paths, source code, commit messages, branch/tag names, or `"knk güncelledim"` messages.
- Separated repo key chains: `VCS_REK_e` (code + manifest) and `SOCIAL_REK_e` (pings + reviews) rotate independently on epoch increment; repo `Admin` controls `SocialHistoryPolicy` (`FromJoin` default / `Full`) and `CodeHistoryPolicy` (`Full` default / `FreshBaseline`).
- `UserRootIdentity` inside the Argon2id-encrypted Recovery Kit holds BOTH Hybrid Signing and Hybrid Recovery KEM keys; epoch keys wrap to active device KEMs AND active member Root Recovery KEMs.
- Server authorization uses opaque `pubkey_hash` + `Role::{Admin, Member, ReadOnly}` updated strictly via admin-signed transitions and CAS (`expected_seq`).
- Honest V1 anti-rollback: clients locally pin `(epoch, seq, state_hash)` and expose a short `state_root_fingerprint` for out-of-band comparison.
- Strict Signing Mode hook (`strict_human_presence: bool`) must be wired into `ng-core` now so Phase 2/3 can plug desktop/Windows Hello approval into the exact same `HumanApprovalGate` trait.

## Review Focus

1. **Cross-context ciphertext/AAD replay:** Server moves a valid encrypted blob or manifest from `repo_A`/`epoch 0` into `repo_B`/`epoch 1`; AEAD decryption must return `CryptoError::AuthenticationFailed` and never mutate local state. *(Tested in Task 2)*
2. **Malicious server rollback & concurrent push race:** Server serves an older `(epoch, seq, state_hash)` than locally pinned, or two teammates push against the same `seq`; rollback must return `SyncError::RollbackDetected` and concurrent push must return `SyncError::ConflictRequiresFetch` without losing commits. *(Tested in Task 6 & Task 7)*
3. **Revoked member post-eviction isolation:** After `Admin` revokes a member (`epoch -> epoch + 1`), `ng-server` rejects the revoked member's CAS push and WebSocket subscription (`403 Forbidden`), AND the revoked member cannot decrypt `epoch + 1` code or social ciphertexts even if obtained directly. *(Tested in Task 3 & Task 7)*
4. **Corrupted / wrong-passphrase `.ngbak` cold restore & server-less recovery:** Restoring a bit-flipped `.ngbak` archive, using the wrong Recovery Kit passphrase, or using a non-member's Recovery Kit fails cleanly before writing local state; any active member's valid Recovery Kit restores full repo + feed offline with no server. *(Tested in Task 8)*
5. **End-to-end Zero-Knowledge leak regression:** Scanning every byte of `ng-server`'s SQLite database and blob store after a full 2-developer workflow (init, secret code commit, `"knk güncelledim"` ping, branch name, filename, push, fetch) finds zero occurrences of any plaintext string. *(Tested in Task 9)*

---

## File Structure

```text
Netground/
├── Cargo.toml                                      # Workspace root & pinned dependency versions
├── crates/
│   ├── ng-crypto/
│   │   ├── Cargo.toml
│   │   ├── src/
│   │   │   ├── lib.rs                              # Public exports & CryptoError
│   │   │   ├── hybrid_kem.rs                       # X25519 + ML-KEM-768 encapsulate/decapsulate
│   │   │   ├── hybrid_sig.rs                       # Ed25519 + ML-DSA-65 sign/verify
│   │   │   ├── identity.rs                         # UserRootIdentity, DeviceIdentity, SafetyNumber, RecoveryKit
│   │   │   ├── envelope.rs                         # XChaCha20-Poly1305 AEAD + AAD framing + KeyEnvelope
│   │   │   ├── epoch.rs                            # VcsEpochKey, SocialEpochKey, keyed dedup, HistoryPolicy
│   │   │   └── membership.rs                       # Role, MembershipTransition, signed epoch rotation
│   │   └── tests/
│   │       └── crypto_vectors.rs                   # Cross-context AAD replay & revocation tests
│   ├── ng-vcs/
│   │   ├── Cargo.toml
│   │   ├── src/
│   │   │   ├── lib.rs                              # Public exports & VcsError
│   │   │   ├── chunks.rs                           # <=1 MiB chunking + keyed-dedup encrypted blob packing
│   │   │   ├── manifest.rs                         # Encrypted RepoManifest, state chain hash, fingerprint
│   │   │   └── git_bridge.rs                       # gix-backed local Git object export/import & ref sync
│   │   └── tests/
│   │       └── vcs_roundtrip.rs                    # Pack -> encrypt -> decrypt -> clone round-trip
│   ├── ng-social/
│   │   ├── Cargo.toml
│   │   ├── src/
│   │   │   ├── lib.rs                              # Public exports & SocialError
│   │   │   └── events.rs                           # CommitPing, ChatNote, ReviewComment, signed encrypted DAG
│   │   └── tests/
│   │       └── social_feed.rs                      # Chained ping/review encrypt, verify & FromJoin filtering
│   ├── ng-sync/
│   │   ├── Cargo.toml
│   │   ├── src/
│   │   │   ├── lib.rs                              # Public exports & SyncError
│   │   │   ├── transport.rs                        # SyncTransport async trait & wire DTOs
│   │   │   ├── pin.rs                              # LocalStatePin anti-rollback & fork detector
│   │   │   └── http_ws.rs                          # reqwest + tokio-tungstenite Zero-Knowledge server client
│   │   └── tests/
│   │       └── anti_rollback.rs                    # Rollback & equivocation pinning tests
│   ├── ng-server/
│   │   ├── Cargo.toml
│   │   ├── src/
│   │   │   ├── main.rs                             # Single-binary entrypoint & CLI flags
│   │   │   ├── lib.rs                              # build_router(ServerConfig) for embedded test servers
│   │   │   ├── auth.rs                             # Pseudonymous registration & Hybrid PQC challenge-response
│   │   │   ├── db.rs                               # SQLite schema & CAS/role/snapshot queries (sqlx)
│   │   │   ├── blobs.rs                            # Content-addressed encrypted blob file storage
│   │   │   ├── routes.rs                           # REST endpoints (auth, repos, members, blobs, manifest, events, snapshots)
│   │   │   └── ws.rs                               # Authorized WebSocket repo event signal broadcaster
│   │   └── tests/
│   │       └── server_cas_auth.rs                  # CAS conflict, revocation rejection & WS auth tests
│   ├── ng-core/
│   │   ├── Cargo.toml
│   │   ├── src/
│   │   │   ├── lib.rs                              # NetgroundClient orchestrator & CoreError
│   │   │   ├── vault.rs                            # SecretVault trait (OsKeyringVault + MemoryVault for tests)
│   │   │   ├── approval.rs                         # HumanApprovalGate trait & StrictMode policy enforcement
│   │   │   ├── store.rs                            # Local repo registry, pins & cached epoch keybags
│   │   │   └── backup.rs                           # .ngbak PQC-signed cold archive export & offline RecoveryKit restore
│   │   └── tests/
│   │       └── cold_backup.rs                      # Corrupted/wrong-passphrase & server-less restore tests
│   └── ng-cli/
│       ├── Cargo.toml
│       ├── src/
│       │   ├── main.rs                             # clap CLI entrypoint (`ng`)
│       │   ├── commands.rs                         # Command handlers delegating to NetgroundClient
│       │   └── tty_gate.rs                         # Interactive TTY HumanApprovalGate for Strict Mode
│       └── tests/
│           └── e2e_zero_knowledge.rs               # 2-dev full workflow + automated server plaintext leak scan
```

---

## Tasks

### Task 0: Toolchain Verification & Rust Workspace Bootstrap

**Files:**
- Create: `Cargo.toml`
- Create: `.gitignore`
- Create: `crates/ng-crypto/Cargo.toml`, `crates/ng-crypto/src/lib.rs`
- Create: `crates/ng-vcs/Cargo.toml`, `crates/ng-vcs/src/lib.rs`
- Create: `crates/ng-social/Cargo.toml`, `crates/ng-social/src/lib.rs`
- Create: `crates/ng-sync/Cargo.toml`, `crates/ng-sync/src/lib.rs`
- Create: `crates/ng-server/Cargo.toml`, `crates/ng-server/src/lib.rs`, `crates/ng-server/src/main.rs`
- Create: `crates/ng-core/Cargo.toml`, `crates/ng-core/src/lib.rs`
- Create: `crates/ng-cli/Cargo.toml`, `crates/ng-cli/src/main.rs`

**Interfaces:**
- Consumes: None (greenfield workspace).
- Produces: Compiling Cargo workspace with all 7 Phase 1 crates, pinned `[workspace.dependencies]`, and initialized Git repository tracking the design spec and plans.

- [x] **Step 1: Verify or install local Rust (`rustup`/`cargo`) and `git` toolchains**

Run: `rustc --version; cargo --version; git --version`
Expected: Valid versions printed for Rust (>= 1.85 stable), Cargo, and Git. (If missing on Windows, install via `winget install Rustlang.Rustup Git.Git` or rustup-init, refresh PATH, and re-verify.)

- [x] **Step 2: Initialize Git repository and `.gitignore`**

Initialize `git init` in `c:\proje\Netground`. Create `.gitignore` ignoring `/target`, `**/*.sqlite*`, `.netground/`, `*.ngbak`, and OS temp files.

- [x] **Step 3: Create workspace `Cargo.toml` and minimal crate stubs**

Define `[workspace]` with `resolver = "2"` and all 7 member crates under `crates/`. Pin `[workspace.dependencies]` for `ml-kem`, `ml-dsa`, `x25519-dalek`, `ed25519-dalek`, `chacha20poly1305`, `blake3`, `argon2`, `rand`, `zeroize`, `serde`, `serde_json`, `postcard`, `thiserror`, `uuid`, `chrono`, `tokio`, `async-trait`, `gix`, `axum`, `sqlx` (`sqlite`, `runtime-tokio`), `reqwest` (`rustls-tls`, `json`), `tokio-tungstenite`, `keyring`, `clap`, `tempfile`. Create minimal `lib.rs` / `main.rs` files.

- [x] **Step 4: Verify workspace compiles cleanly**

Run: `cargo check --workspace`
Expected: PASS (`Finished dev profile` with 0 errors).

- [x] **Step 5: Commit workspace bootstrap and docs**

```powershell
git add Cargo.toml .gitignore crates/ docs/
git commit -m "chore: bootstrap Netground Rust workspace and design docs"
```

---

### Task 1: Hybrid PQC Primitives, Identities, Safety Numbers & Recovery Kit (`ng-crypto`)

**Files:**
- Modify: `crates/ng-crypto/src/lib.rs`
- Create: `crates/ng-crypto/src/hybrid_kem.rs`
- Create: `crates/ng-crypto/src/hybrid_sig.rs`
- Create: `crates/ng-crypto/src/identity.rs`

**Interfaces:**
- Consumes: `ml-kem`, `ml-dsa`, `x25519-dalek`, `ed25519-dalek`, `blake3`, `argon2`, `chacha20poly1305`, `zeroize`.
- Produces:
  - `pub enum CryptoError { AuthenticationFailed, InvalidSignature, InvalidKeyLength, KemFailure, KdfError, RecoveryDecryptFailed, Serialization(String) }`
  - `pub struct HybridKemKeypair` / `pub struct HybridKemPublicKey` / `pub struct HybridKemCiphertext` with `HybridKemKeypair::generate()`, `HybridKemPublicKey::encapsulate(&self, context: &[u8]) -> Result<(HybridKemCiphertext, [u8; 32]), CryptoError>`, `HybridKemKeypair::decapsulate(&self, ct: &HybridKemCiphertext, context: &[u8]) -> Result<[u8; 32], CryptoError>`
  - `pub struct HybridSigningKeypair` / `pub struct HybridVerifyingKey` / `pub struct HybridSignature` with `HybridSigningKeypair::generate()`, `sign(&self, domain: &str, msg: &[u8]) -> HybridSignature`, `HybridVerifyingKey::verify(&self, domain: &str, msg: &[u8], sig: &HybridSignature) -> Result<(), CryptoError>`
  - `pub struct UserRootIdentity { pub signing: HybridSigningKeypair, pub recovery_kem: HybridKemKeypair }` with `pubkey_hash(&self) -> [u8; 32]` and `public_bundle(&self) -> UserPublicBundle`
  - `pub struct DeviceIdentity { pub device_id: Uuid, pub signing: HybridSigningKeypair, pub kem: HybridKemKeypair }` with `public_bundle(&self) -> DevicePublicBundle`
  - `pub fn format_safety_number(a: &UserPublicBundle, b: &UserPublicBundle) -> String` (order-independent 12-group 5-digit human-verifiable fingerprint)
  - `pub struct RecoveryKit` with `RecoveryKit::seal(root: &UserRootIdentity, passphrase: &str) -> Result<Vec<u8>, CryptoError>` and `RecoveryKit::open(bytes: &[u8], passphrase: &str) -> Result<UserRootIdentity, CryptoError>`

- [x] **Step 1: Write failing unit tests for hybrid KEM, hybrid signatures, safety numbers, and Recovery Kit**

Add tests in `crates/ng-crypto/src/identity.rs` (under `#[cfg(test)]`):
```rust
#[test]
fn hybrid_kem_roundtrip_and_tamper_rejection() {
    let kp = HybridKemKeypair::generate();
    let (mut ct, ss_sender) = kp.public_key().encapsulate(b"repo-wrap").unwrap();
    let ss_recv = kp.decapsulate(&ct, b"repo-wrap").unwrap();
    assert_eq!(ss_sender, ss_recv);
    assert_ne!(ss_sender, kp.decapsulate(&ct, b"wrong-context").unwrap());
    ct.mlkem_ct[0] ^= 0xFF;
    assert_ne!(ss_sender, kp.decapsulate(&ct, b"repo-wrap").unwrap());
}

#[test]
fn hybrid_signature_requires_both_ed25519_and_mldsa65() {
    let kp = HybridSigningKeypair::generate();
    let sig = kp.sign("netground-v1-test", b"hello pqc");
    assert!(kp.verifying_key().verify("netground-v1-test", b"hello pqc", &sig).is_ok());

    let mut bad_ed = sig.clone();
    bad_ed.ed25519_sig[0] ^= 0x01;
    assert!(matches!(kp.verifying_key().verify("netground-v1-test", b"hello pqc", &bad_ed), Err(CryptoError::InvalidSignature)));

    let mut bad_pqc = sig.clone();
    bad_pqc.mldsa_sig[0] ^= 0x01;
    assert!(matches!(kp.verifying_key().verify("netground-v1-test", b"hello pqc", &bad_pqc), Err(CryptoError::InvalidSignature)));
}

#[test]
fn safety_number_is_symmetric_and_recovery_kit_roundtrips() {
    let alice = UserRootIdentity::generate();
    let bob = UserRootIdentity::generate();
    assert_eq!(
        format_safety_number(&alice.public_bundle(), &bob.public_bundle()),
        format_safety_number(&bob.public_bundle(), &alice.public_bundle())
    );
    let sealed = RecoveryKit::seal(&alice, "correct-horse-battery-staple").unwrap();
    assert!(matches!(RecoveryKit::open(&sealed, "wrong-pass"), Err(CryptoError::RecoveryDecryptFailed)));
    let restored = RecoveryKit::open(&sealed, "correct-horse-battery-staple").unwrap();
    assert_eq!(alice.pubkey_hash(), restored.pubkey_hash());
}
```

- [x] **Step 2: Run tests to verify failure**

Run: `cargo test -p ng-crypto`
Expected: FAIL (unresolved imports / missing modules).

- [x] **Step 3: Implement `hybrid_kem.rs`, `hybrid_sig.rs`, `identity.rs`, and wire `lib.rs`**

- `hybrid_kem.rs`: Combine `X25519` static/ephemeral DH + `MlKem768` encapsulation; derive the 32-byte shared secret with `blake3::derive_key("netground-v1-hybrid-kem", &(x25519_ss || mlkem_ss || context))`. Zeroize secret key bytes on drop.
- `hybrid_sig.rs`: Domain-separate input as `BLAKE3(domain || 0x00 || msg)` before signing with BOTH `Ed25519` and `MlDsa65`; `verify` fails with `CryptoError::InvalidSignature` unless BOTH verifications succeed.
- `identity.rs`: Implement `UserRootIdentity` (Hybrid Signing + Hybrid Recovery KEM), `DeviceIdentity`, order-independent `format_safety_number` (sort canonical public bundle hashes before hashing into 12 groups of 5 decimal digits), and `RecoveryKit` using `Argon2id` (memory >= 64 MiB in prod, configurable lower cost only under `#[cfg(test)]` if needed, or explicit `Argon2Params`) + `XChaCha20-Poly1305` with AAD `"netground-v1-recovery-kit"`.

- [x] **Step 4: Run tests to verify pass**

Run: `cargo test -p ng-crypto`
Expected: PASS (all 3 tests green).

- [x] **Step 5: Commit**

```powershell
git add crates/ng-crypto/
git commit -m "feat(ng-crypto): add hybrid ML-KEM-768/ML-DSA-65 identities and recovery kit"
```

---

### Task 2: AEAD Envelope, Separated `VCS_REK`/`SOCIAL_REK` Epoch Keys & Keyed Deduplication (`ng-crypto`)

**Files:**
- Create: `crates/ng-crypto/src/envelope.rs`
- Create: `crates/ng-crypto/src/epoch.rs`
- Modify: `crates/ng-crypto/src/lib.rs`
- Create: `crates/ng-crypto/tests/crypto_vectors.rs`

**Interfaces:**
- Consumes: `HybridKemKeypair`, `HybridKemPublicKey`, `HybridKemCiphertext`, `CryptoError` from Task 1.
- Produces:
  - `pub const PROTOCOL_VERSION: u16 = 1;`
  - `pub enum ObjectType { BlobChunk = 1, RepoManifest = 2, SocialEvent = 3, KeyBag = 4, ColdBackup = 5 }`
  - `pub struct AadContext { pub protocol_version: u16, pub repo_id: Uuid, pub epoch: u64, pub object_type: ObjectType }`
  - `pub struct EncryptedEnvelope { pub aad: AadContext, pub nonce: [u8; 24], pub ciphertext: Vec<u8> }`
  - `pub fn seal_envelope(key: &[u8; 32], aad: AadContext, plaintext: &[u8]) -> Result<EncryptedEnvelope, CryptoError>`
  - `pub fn open_envelope(key: &[u8; 32], expected_aad: &AadContext, env: &EncryptedEnvelope) -> Result<Vec<u8>, CryptoError>`
  - `pub struct VcsEpochKey { pub epoch: u64, secret: [u8; 32] }` with `generate(epoch: u64)`, `blob_enc_key(&self) -> [u8; 32]`, `manifest_enc_key(&self) -> [u8; 32]`, `dedup_mac_key(&self) -> [u8; 32]`, `compute_blob_id(&self, plaintext_chunk: &[u8]) -> [u8; 32]`
  - `pub struct SocialEpochKey { pub epoch: u64, secret: [u8; 32] }` with `generate(epoch: u64)`, `social_enc_key(&self) -> [u8; 32]`
  - `pub enum SocialHistoryPolicy { FromJoin, Full }` and `pub enum CodeHistoryPolicy { Full, FreshBaseline }`
  - `pub struct WrappedKeySlot { pub recipient_key_hash: [u8; 32], pub kem_ct: HybridKemCiphertext, pub wrapped_key: EncryptedEnvelope }`
  - `pub fn wrap_secret_for_recipient(repo_id: Uuid, epoch: u64, recipient_pk: &HybridKemPublicKey, secret: &[u8; 32]) -> Result<WrappedKeySlot, CryptoError>`
  - `pub fn unwrap_secret(repo_id: Uuid, epoch: u64, recipient_kp: &HybridKemKeypair, slot: &WrappedKeySlot) -> Result<[u8; 32], CryptoError>`

- [x] **Step 1: Write failing tests including Review Focus #1 (cross-context AAD replay) and keyed dedup isolation**

Create `crates/ng-crypto/tests/crypto_vectors.rs`:
```rust
#[test]
fn cross_context_aad_replay_fails_authentication() {
    let repo_a = Uuid::new_v4();
    let repo_b = Uuid::new_v4();
    let vcs_key = VcsEpochKey::generate(0);
    let aad_a = AadContext { protocol_version: PROTOCOL_VERSION, repo_id: repo_a, epoch: 0, object_type: ObjectType::BlobChunk };
    let env = seal_envelope(&vcs_key.blob_enc_key(), aad_a.clone(), b"secret source code").unwrap();

    // Same repo, wrong epoch
    let wrong_epoch = AadContext { epoch: 1, ..aad_a.clone() };
    assert!(matches!(open_envelope(&vcs_key.blob_enc_key(), &wrong_epoch, &env), Err(CryptoError::AuthenticationFailed)));

    // Different repo
    let wrong_repo = AadContext { repo_id: repo_b, ..aad_a.clone() };
    assert!(matches!(open_envelope(&vcs_key.blob_enc_key(), &wrong_repo, &env), Err(CryptoError::AuthenticationFailed)));

    // Wrong object type
    let wrong_type = AadContext { object_type: ObjectType::RepoManifest, ..aad_a };
    assert!(matches!(open_envelope(&vcs_key.blob_enc_key(), &wrong_type, &env), Err(CryptoError::AuthenticationFailed)));
}

#[test]
fn keyed_dedup_differs_across_repos_and_matches_within_same_epoch() {
    let k1 = VcsEpochKey::generate(0);
    let k2 = VcsEpochKey::generate(0);
    assert_eq!(k1.compute_blob_id(b"fn main() {}"), k1.compute_blob_id(b"fn main() {}"));
    assert_ne!(k1.compute_blob_id(b"fn main() {}"), k2.compute_blob_id(b"fn main() {}"));
}
```

- [x] **Step 2: Run tests to verify failure**

Run: `cargo test -p ng-crypto --test crypto_vectors`
Expected: FAIL (missing `envelope` and `epoch` modules).

- [x] **Step 3: Implement `envelope.rs` and `epoch.rs`**

- `envelope.rs`: Canonical byte encoding of `AadContext` (`u16 BE || 16B UUID || u64 BE || u8 object_type`), random 24-byte nonce via `OsRng`, `XChaCha20Poly1305` encrypt/decrypt verifying `env.aad == *expected_aad` AND AEAD tag. Implement `wrap_secret_for_recipient` and `unwrap_secret` using `HybridKemPublicKey::encapsulate` with context `aad_bytes`.
- `epoch.rs`: Derive domain-separated subkeys using `blake3::keyed_hash(&self.secret, domain_label)` (e.g. `b"ng-v1-blob-enc"`, `b"ng-v1-manifest-enc"`, `b"ng-v1-dedup-mac"`, `b"ng-v1-social-enc"`). Compute `blob_id` via `blake3::keyed_hash(&self.dedup_mac_key(), plaintext_chunk)`. Zeroize `VcsEpochKey` and `SocialEpochKey` on drop.

- [x] **Step 4: Run tests to verify pass**

Run: `cargo test -p ng-crypto`
Expected: PASS.

- [x] **Step 5: Commit**

```powershell
git add crates/ng-crypto/
git commit -m "feat(ng-crypto): add AEAD envelopes, separated epoch keys and keyed dedup"
```

---

### Task 3: Signed Epoch Transitions, Repo Roles & Owner-Controlled History Keybags (`ng-crypto`)

**Files:**
- Create: `crates/ng-crypto/src/membership.rs`
- Modify: `crates/ng-crypto/src/lib.rs`
- Modify: `crates/ng-crypto/tests/crypto_vectors.rs`

**Interfaces:**
- Consumes: `UserPublicBundle`, `DevicePublicBundle`, `HybridSigningKeypair`, `VcsEpochKey`, `SocialEpochKey`, `SocialHistoryPolicy`, `CodeHistoryPolicy`, `WrappedKeySlot`, `EncryptedEnvelope` from Tasks 1–2.
- Produces:
  - `pub enum Role { Admin, Member, ReadOnly }`
  - `pub struct MemberEntry { pub user_pubkey_hash: [u8; 32], pub role: Role, pub user_public: UserPublicBundle, pub devices: Vec<DevicePublicBundle> }` with `MemberEntry::from_identities(root: &UserRootIdentity, dev: &DeviceIdentity, role: Role) -> Self`
  - `pub struct RepoPolicy { pub social_history: SocialHistoryPolicy, pub code_history: CodeHistoryPolicy, pub strict_human_presence: bool }`
  - `pub struct EpochBundle { pub repo_id: Uuid, pub epoch: u64, pub prev_transition_hash: Option<[u8; 32]>, pub policy: RepoPolicy, pub members: Vec<MemberEntry>, pub vcs_key_slots: Vec<WrappedKeySlot>, pub social_key_slots: Vec<WrappedKeySlot>, pub encrypted_vcs_history_bag: Option<EncryptedEnvelope>, pub encrypted_social_history_bag: Option<EncryptedEnvelope>, pub author_pubkey_hash: [u8; 32], pub signature: HybridSignature }`
  - `pub fn create_initial_epoch(repo_id: Uuid, admin_root: &UserRootIdentity, admin_device: &DeviceIdentity, policy: RepoPolicy) -> Result<(EpochBundle, VcsEpochKey, SocialEpochKey), CryptoError>`
  - `pub fn rotate_epoch(prev: &EpochBundle, prev_vcs_history: &[VcsEpochKey], prev_social_history: &[SocialEpochKey], new_members: Vec<MemberEntry>, policy: RepoPolicy, admin_signer: &HybridSigningKeypair, admin_pubkey_hash: [u8; 32], grant_social_history_to: &[[u8; 32]]) -> Result<(EpochBundle, VcsEpochKey, SocialEpochKey), CryptoError>`
  - `pub fn verify_epoch_bundle(bundle: &EpochBundle, prev: Option<&EpochBundle>) -> Result<(), CryptoError>`
  - `pub fn unwrap_epoch_keys_for_member(bundle: &EpochBundle, recipient_kem: &HybridKemKeypair) -> Result<(VcsEpochKey, SocialEpochKey, Vec<VcsEpochKey>, Vec<SocialEpochKey>), CryptoError>`

- [x] **Step 1: Write failing tests covering Review Focus #3 (revoked member isolation) and owner-controlled `FromJoin` vs `Full` social history**

Append to `crates/ng-crypto/tests/crypto_vectors.rs`:
```rust
#[test]
fn revoked_member_cannot_unwrap_next_epoch_and_new_member_respects_social_history_policy() {
    let admin = UserRootIdentity::generate();
    let admin_dev = DeviceIdentity::generate();
    let bob = UserRootIdentity::generate();
    let bob_dev = DeviceIdentity::generate();
    let carol = UserRootIdentity::generate();
    let carol_dev = DeviceIdentity::generate();
    let repo_id = Uuid::new_v4();

    // Epoch 0: admin + bob
    let policy = RepoPolicy {
        social_history: SocialHistoryPolicy::FromJoin,
        code_history: CodeHistoryPolicy::Full,
        strict_human_presence: false,
    };
    let (e0, vcs0, soc0) = create_initial_epoch(repo_id, &admin, &admin_dev, policy.clone()).unwrap();
    let members_e1 = vec![
        MemberEntry::from_identities(&admin, &admin_dev, Role::Admin),
        MemberEntry::from_identities(&bob, &bob_dev, Role::Member),
    ];
    let (e1, vcs1, soc1) = rotate_epoch(&e0, &[vcs0.clone()], &[soc0.clone()], members_e1, policy.clone(), &admin.signing, admin.pubkey_hash(), &[]).unwrap();
    assert!(verify_epoch_bundle(&e1, Some(&e0)).is_ok());

    // Epoch 2: revoke bob, invite carol with FromJoin (carol gets full VCS history, NO prior social history)
    let members_e2 = vec![
        MemberEntry::from_identities(&admin, &admin_dev, Role::Admin),
        MemberEntry::from_identities(&carol, &carol_dev, Role::Member),
    ];
    let (e2, _vcs2, _soc2) = rotate_epoch(
        &e1,
        &[vcs0, vcs1],
        &[soc0, soc1],
        members_e2,
        policy,
        &admin.signing,
        admin.pubkey_hash(),
        &[admin.pubkey_hash()],
    ).unwrap();

    // Bob (revoked) cannot unwrap epoch 2 with either device or recovery KEM
    assert!(unwrap_epoch_keys_for_member(&e2, &bob_dev.kem).is_err());
    assert!(unwrap_epoch_keys_for_member(&e2, &bob.recovery_kem).is_err());

    // Carol gets VCS epoch 2 + prior VCS epochs (0, 1), gets Social epoch 2, but 0 prior social epochs
    let (c_vcs, c_soc, c_vcs_hist, c_soc_hist) = unwrap_epoch_keys_for_member(&e2, &carol_dev.kem).unwrap();
    assert_eq!(c_vcs.epoch, 2);
    assert_eq!(c_soc.epoch, 2);
    assert_eq!(c_vcs_hist.len(), 2);
    assert!(c_soc_hist.is_empty());

    // Admin's Recovery Kit KEM can also unwrap epoch 2 + full history
    let (a_vcs, _, a_vcs_hist, a_soc_hist) = unwrap_epoch_keys_for_member(&e2, &admin.recovery_kem).unwrap();
    assert_eq!(a_vcs.epoch, 2);
    assert_eq!(a_vcs_hist.len(), 2);
    assert_eq!(a_soc_hist.len(), 2);
}
```

- [x] **Step 2: Run tests to verify failure**

Run: `cargo test -p ng-crypto --test crypto_vectors`
Expected: FAIL (`membership` module missing).

- [x] **Step 3: Implement `membership.rs`**

- Wrap `VcsEpochKey` and `SocialEpochKey` for every member's active `DevicePublicBundle.kem` AND `UserPublicBundle.recovery_kem`.
- When `policy.code_history == CodeHistoryPolicy::Full`, encrypt `prev_vcs_history` under `VCS_REK_{e+1}` as `encrypted_vcs_history_bag`; when `CodeHistoryPolicy::FreshBaseline`, leave `encrypted_vcs_history_bag = None` (signaling `ng-core` to push a fresh baseline bundle under `VCS_REK_{e+1}`).
- For `encrypted_social_history_bag`: encrypt `prev_social_history` with a fresh random `social_hist_key`, and wrap `social_hist_key` only for recipients matching `grant_social_history_to` (or all members when `policy.social_history == SocialHistoryPolicy::Full`).
- `verify_epoch_bundle`: verify `author_pubkey_hash` is an `Admin` in `prev` (or self-signed for `epoch == 0`), verify `prev_transition_hash == hash(prev)` and `epoch == prev.epoch + 1`, and verify Hybrid PQC signature over canonical `postcard` bytes excluding `signature`.

- [x] **Step 4: Run tests to verify pass**

Run: `cargo test -p ng-crypto`
Expected: PASS.

- [x] **Step 5: Commit**

```powershell
git add crates/ng-crypto/
git commit -m "feat(ng-crypto): add signed epoch transitions, revocation and policy-scoped keybags"
```

---

### Task 4: Git-Compatible Encrypted Object Store & Manifest (`ng-vcs`)

**Files:**
- Modify: `crates/ng-vcs/src/lib.rs`
- Create: `crates/ng-vcs/src/chunks.rs`
- Create: `crates/ng-vcs/src/manifest.rs`
- Create: `crates/ng-vcs/src/git_bridge.rs`
- Create: `crates/ng-vcs/tests/vcs_roundtrip.rs`

**Interfaces:**
- Consumes: `VcsEpochKey`, `AadContext`, `ObjectType`, `EncryptedEnvelope`, `HybridSigningKeypair`, `HybridVerifyingKey`, `HybridSignature` from `ng-crypto`; `gix`.
- Produces:
  - `pub const MAX_CHUNK_BYTES: usize = 1024 * 1024;` (1 MiB)
  - `pub struct EncryptedBlobChunk { pub blob_id: [u8; 32], pub epoch: u64, pub envelope: EncryptedEnvelope }`
  - `pub fn split_and_encrypt_pack(repo_id: Uuid, key: &VcsEpochKey, raw_pack: &[u8]) -> Result<(Vec<[u8; 32]>, Vec<EncryptedBlobChunk>), VcsError>`
  - `pub fn decrypt_and_join_pack(repo_id: Uuid, keys: &HashMap<u64, VcsEpochKey>, ordered_ids: &[[u8; 32]], chunks: &HashMap<[u8; 32], EncryptedBlobChunk>) -> Result<Vec<u8>, VcsError>`
  - `pub struct ManifestPayload { pub repo_name: String, pub refs: BTreeMap<String, String>, pub pack_manifest: Vec<PackRecord> }` where `PackRecord { pub pack_id: [u8; 32], pub epoch: u64, pub chunk_ids: Vec<[u8; 32]> }`
  - `pub struct SignedManifest { pub repo_id: Uuid, pub epoch: u64, pub seq: u64, pub prev_state_hash: Option<[u8; 32]>, pub encrypted_payload: EncryptedEnvelope, pub author_pubkey_hash: [u8; 32], pub signature: HybridSignature }` with `state_hash(&self) -> [u8; 32]` and `state_root_fingerprint(&self) -> String` (short 16-hex human-comparable root)
  - `pub fn create_signed_manifest(repo_id: Uuid, key: &VcsEpochKey, seq: u64, prev_state_hash: Option<[u8; 32]>, payload: &ManifestPayload, signer: &HybridSigningKeypair, author_pubkey_hash: [u8; 32]) -> Result<SignedManifest, VcsError>`
  - `pub fn verify_and_decrypt_manifest(manifest: &SignedManifest, keys: &HashMap<u64, VcsEpochKey>, verifier: &HybridVerifyingKey) -> Result<ManifestPayload, VcsError>`
  - `pub fn export_git_objects_bundle(repo_path: &Path, known_oids: &HashSet<String>) -> Result<(Vec<u8>, BTreeMap<String, String>, HashSet<String>), VcsError>`
  - `pub fn import_git_objects_bundle(repo_path: &Path, bundle_bytes: &[u8], remote_refs: &BTreeMap<String, String>) -> Result<(), VcsError>`

- [x] **Step 1: Write failing round-trip test for packing, encrypting, decrypting, and cloning a Git repo**

Create `crates/ng-vcs/tests/vcs_roundtrip.rs`:
```rust
#[test]
fn git_repo_packs_encrypts_verifies_manifest_and_restores_into_fresh_clone() {
    // 1. Create temp git repo A with a commit containing "secret-netground-code" on branch "main"
    // 2. Call export_git_objects_bundle -> split_and_encrypt_pack -> sign_manifest
    // 3. Verify ciphertext chunks do NOT contain "secret-netground-code" or "main"
    // 4. Verify SignedManifest signature and state_root_fingerprint
    // 5. Decrypt manifest & chunks in temp git repo B via import_git_objects_bundle
    // 6. Assert refs/remotes/netground/main points to the exact commit OID and file content matches "secret-netground-code"
}
```

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-vcs --test vcs_roundtrip`
Expected: FAIL (missing modules).

- [x] **Step 3: Implement `chunks.rs`, `manifest.rs`, and `git_bridge.rs`**

- `chunks.rs`: Split raw object bundle bytes into `<= MAX_CHUNK_BYTES` slices, compute `blob_id = key.compute_blob_id(slice)`, seal each with `ObjectType::BlobChunk` and `key.blob_enc_key()`. On decrypt, verify `blob_id == key.compute_blob_id(&plaintext)` to guarantee chunk integrity against substitution.
- `manifest.rs`: Serialize `ManifestPayload` with `postcard`, encrypt under `key.manifest_enc_key()` with `ObjectType::RepoManifest`, chain `prev_state_hash`, sign with `HybridSigningKeypair` domain `"netground-v1-manifest"`.
- `git_bridge.rs`: Use `gix` to open/init Git repos, walk reachable Git objects (`commit`, `tree`, `blob`, `tag`) excluding `known_oids`, serialize as a deterministic length-prefixed `(oid, kind, raw_data)` object bundle, and on import write each object into `repo_path/.git/objects` via `gix` ODB write and update `refs/remotes/netground/<branch>`.

- [x] **Step 4: Run tests to verify pass**

Run: `cargo test -p ng-vcs`
Expected: PASS.

- [x] **Step 5: Commit**

```powershell
git add crates/ng-vcs/
git commit -m "feat(ng-vcs): add gitoxide encrypted object packing and signed manifest chain"
```

---

### Task 5: E2EE `"knk güncelledim"` Social Commit & Review Event Log (`ng-social`)

**Files:**
- Modify: `crates/ng-social/src/lib.rs`
- Create: `crates/ng-social/src/events.rs`
- Create: `crates/ng-social/tests/social_feed.rs`

**Interfaces:**
- Consumes: `SocialEpochKey`, `AadContext`, `ObjectType`, `EncryptedEnvelope`, `HybridSigningKeypair`, `HybridVerifyingKey`, `HybridSignature` from `ng-crypto`.
- Produces:
  - `pub enum ReviewStatus { CommentOnly, Lgtm, ChangesRequested }`
  - `pub enum SocialEventKind { CommitPing { message: String, commit_oid: String, changed_files_count: u32, mentions: Vec<String> }, ChatNote { message: String, mentions: Vec<String> }, ReviewComment { commit_oid: String, file_path: String, start_line: u32, end_line: u32, body: String, status: ReviewStatus } }`
  - `pub struct SocialEventPayload { pub author_display_hint: String, pub created_at_unix: i64, pub kind: SocialEventKind }`
  - `pub struct SignedSocialEvent { pub repo_id: Uuid, pub epoch: u64, pub seq: u64, pub prev_event_hash: Option<[u8; 32]>, pub encrypted_payload: EncryptedEnvelope, pub author_pubkey_hash: [u8; 32], pub signature: HybridSignature }` with `event_hash(&self) -> [u8; 32]`
  - `pub fn create_signed_event(repo_id: Uuid, key: &SocialEpochKey, seq: u64, prev_hash: Option<[u8; 32]>, payload: &SocialEventPayload, signer: &HybridSigningKeypair, author_pubkey_hash: [u8; 32]) -> Result<SignedSocialEvent, SocialError>`
  - `pub fn verify_and_decrypt_event(event: &SignedSocialEvent, keys: &HashMap<u64, SocialEpochKey>, verifier: &HybridVerifyingKey, expected_prev_hash: Option<[u8; 32]>) -> Result<Option<SocialEventPayload>, SocialError>` (returns `Ok(None)` cleanly when the event belongs to a pre-join epoch whose `SocialEpochKey` the user does not hold, while still verifying the signature chain!)

- [x] **Step 1: Write failing tests for `"knk güncelledim"` CommitPing, ReviewComment, chain tamper detection, and `FromJoin` key-unavailable graceful skip**

Create `crates/ng-social/tests/social_feed.rs`:
```rust
#[test]
fn social_event_chain_encrypts_verifies_and_skips_pre_join_epochs_cleanly() {
    // 1. Create CommitPing ("knk auth tarafını güncelledim, pull al") in epoch 0, seq 1
    // 2. Chain ReviewComment (Lgtm) in epoch 1, seq 2 with prev_event_hash = e1.event_hash()
    // 3. Assert ciphertext does not contain "knk auth"
    // 4. Member with epochs {0, 1} decrypts both events in order
    // 5. New FromJoin member with only epoch {1} gets Ok(None) for seq 1 and Ok(Some(ReviewComment)) for seq 2
    // 6. Tampering prev_event_hash returns Err(SocialError::BrokenChain)
}
```

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-social --test social_feed`
Expected: FAIL.

- [x] **Step 3: Implement `crates/ng-social/src/events.rs`**

Sign canonical event metadata + ciphertext hash with domain `"netground-v1-social-event"`, check `expected_prev_hash` before decryption, and return `Ok(None)` when `keys.get(&event.epoch)` is `None` (so `FromJoin` members can verify the causal chain without failing on inaccessible historical epochs).

- [x] **Step 4: Run tests to verify pass**

Run: `cargo test -p ng-social`
Expected: PASS.

- [x] **Step 5: Commit**

```powershell
git add crates/ng-social/
git commit -m "feat(ng-social): add E2EE social commit ping and review event chain"
```

---

### Task 6: `SyncTransport` Trait, Local Anti-Rollback Pinning & HTTP/WS Client (`ng-sync`)

**Files:**
- Modify: `crates/ng-sync/src/lib.rs`
- Create: `crates/ng-sync/src/transport.rs`
- Create: `crates/ng-sync/src/pin.rs`
- Create: `crates/ng-sync/src/http_ws.rs`
- Create: `crates/ng-sync/tests/anti_rollback.rs`

**Interfaces:**
- Consumes: `EpochBundle`, `HybridSigningKeypair` (`ng-crypto`), `EncryptedBlobChunk`, `SignedManifest` (`ng-vcs`), `SignedSocialEvent` (`ng-social`).
- Produces:
  - `pub enum SyncError { RollbackDetected { pinned_seq: u64, received_seq: u64 }, EquivocationDetected { seq: u64, pinned_hash: [u8; 32], received_hash: [u8; 32] }, ConflictRequiresFetch { server_seq: u64 }, Unauthorized, Forbidden, NotFound, Network(String), Protocol(String) }`
  - `pub struct LocalStatePin { pub repo_id: Uuid, pub manifest_epoch: u64, pub manifest_seq: u64, pub manifest_hash: [u8; 32], pub social_seq: u64, pub social_hash: Option<[u8; 32]> }` with `verify_and_advance_manifest(&mut self, manifest: &SignedManifest) -> Result<(), SyncError>`
  - `pub struct SnapshotRecord { pub snapshot_id: Uuid, pub repo_id: Uuid, pub manifest_seq: u64, pub created_at_unix: i64, pub label_encrypted: EncryptedEnvelope }`
  - `#[async_trait] pub trait SyncTransport: Send + Sync` with methods:
    - `register_identity(&self, pubkey_hash: [u8; 32], verifying_key: &HybridVerifyingKey, invite_code: Option<&str>) -> Result<(), SyncError>`
    - `authenticate(&self, pubkey_hash: [u8; 32], signer: &HybridSigningKeypair) -> Result<String, SyncError>`
    - `create_repo(&self, initial_epoch: &EpochBundle) -> Result<(), SyncError>`
    - `push_epoch(&self, expected_epoch: u64, next_epoch: &EpochBundle) -> Result<(), SyncError>`
    - `fetch_epochs(&self, repo_id: Uuid, since_epoch: u64) -> Result<Vec<EpochBundle>, SyncError>`
    - `upload_blobs(&self, repo_id: Uuid, blobs: &[EncryptedBlobChunk]) -> Result<(), SyncError>`
    - `download_blobs(&self, repo_id: Uuid, blob_ids: &[[u8; 32]]) -> Result<Vec<EncryptedBlobChunk>, SyncError>`
    - `push_manifest_cas(&self, expected_seq: u64, manifest: &SignedManifest) -> Result<(), SyncError>`
    - `fetch_latest_manifest(&self, repo_id: Uuid) -> Result<Option<SignedManifest>, SyncError>`
    - `push_social_event(&self, expected_seq: u64, event: &SignedSocialEvent) -> Result<(), SyncError>`
    - `fetch_social_events(&self, repo_id: Uuid, since_seq: u64) -> Result<Vec<SignedSocialEvent>, SyncError>`
    - `create_snapshot(&self, repo_id: Uuid, manifest_seq: u64, label_encrypted: &EncryptedEnvelope) -> Result<SnapshotRecord, SyncError>`
    - `list_snapshots(&self, repo_id: Uuid) -> Result<Vec<SnapshotRecord>, SyncError>`
  - `pub struct HttpWsTransport` implementing `SyncTransport` + `subscribe_repo_signals(&self, repo_id: Uuid) -> Result<mpsc::Receiver<RepoSignal>, SyncError>`

- [x] **Step 1: Write failing tests for Review Focus #2 (rollback detection and equivocation/fork detection)**

Create `crates/ng-sync/tests/anti_rollback.rs`:
```rust
#[test]
fn local_state_pin_rejects_rollback_and_same_seq_equivocation() {
    // 1. Advance LocalStatePin to seq=1 (hash H1) and seq=2 (hash H2)
    // 2. Feeding seq=1 again MUST return Err(SyncError::RollbackDetected { pinned_seq: 2, received_seq: 1 })
    // 3. Feeding a different manifest at seq=2 with hash H2_evil MUST return Err(SyncError::EquivocationDetected { .. })
    // 4. Feeding seq=3 with prev_state_hash == Some(H2) succeeds and advances pin to seq=3
}
```

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-sync --test anti_rollback`
Expected: FAIL.

- [x] **Step 3: Implement `transport.rs`, `pin.rs`, and `http_ws.rs`**

- `pin.rs`: Reject `manifest.seq < self.manifest_seq` (`RollbackDetected`), reject `manifest.seq == self.manifest_seq && hash != self.manifest_hash` (`EquivocationDetected`), and for `manifest.seq == self.manifest_seq + 1` require `manifest.prev_state_hash == Some(self.manifest_hash)`.
- `http_ws.rs`: Implement `reqwest` JSON/binary endpoints matching Task 7's `ng-server` routes (`/v1/auth/register`, `/v1/auth/challenge`, `/v1/auth/verify`, `/v1/repos/...`, `/v1/ws/:repo_id`) with bearer token from challenge-response and HTTP `409` mapped to `SyncError::ConflictRequiresFetch`, `403` mapped to `SyncError::Forbidden`.

- [x] **Step 4: Run tests to verify pass**

Run: `cargo test -p ng-sync`
Expected: PASS.

- [x] **Step 5: Commit**

```powershell
git add crates/ng-sync/
git commit -m "feat(ng-sync): add SyncTransport trait, anti-rollback pinning and HTTP/WS client"
```

---

### Task 7: Single-Binary Zero-Knowledge Server (`ng-server`)

**Files:**
- Modify: `crates/ng-server/src/lib.rs`, `crates/ng-server/src/main.rs`
- Create: `crates/ng-server/src/db.rs`
- Create: `crates/ng-server/src/blobs.rs`
- Create: `crates/ng-server/src/auth.rs`
- Create: `crates/ng-server/src/routes.rs`
- Create: `crates/ng-server/src/ws.rs`
- Create: `crates/ng-server/tests/server_cas_auth.rs`

**Interfaces:**
- Consumes: `EpochBundle`, `verify_epoch_bundle`, `HybridVerifyingKey`, `HybridSignature` (`ng-crypto`), `SignedManifest` (`ng-vcs`), `SignedSocialEvent` (`ng-social`), `HttpWsTransport` (`ng-sync` in integration tests).
- Produces:
  - `pub struct ServerConfig { pub bind_addr: SocketAddr, pub db_url: String, pub blob_dir: PathBuf, pub registration_invite_code: Option<String> }`
  - `pub async fn build_router(config: ServerConfig) -> Result<axum::Router, ServerError>`
  - Single executable `netground-server` with zero-knowledge SQLite tables (`identities`, `repos`, `repo_members`, `epochs`, `manifests`, `social_events`, `snapshots`).

- [x] **Step 1: Write failing integration tests covering Review Focus #2 (CAS push race) & Review Focus #3 (revoked member rejected on push & WebSocket)**

Create `crates/ng-server/tests/server_cas_auth.rs`:
```rust
#[tokio::test]
async fn server_enforces_pqc_auth_cas_conflict_and_revocation() {
    // 1. Start embedded axum server on 127.0.0.1:0 with temp SQLite & temp blob dir
    // 2. Register & authenticate Alice (Admin) and Bob (Member) via Hybrid PQC challenge-response
    // 3. Alice creates repo (epoch 0) and invites Bob (epoch 1)
    // 4. Alice pushes manifest seq=1 (expected_seq=0) -> Ok
    // 5. Bob concurrently pushes manifest seq=1 (expected_seq=0) -> Err(SyncError::ConflictRequiresFetch { server_seq: 1 })
    // 6. Alice revokes Bob (epoch 2)
    // 7. Bob tries push_manifest_cas -> Err(SyncError::Forbidden)
    // 8. Bob tries subscribe_repo_signals -> Err(SyncError::Forbidden)
}
```

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-server --test server_cas_auth`
Expected: FAIL.

- [x] **Step 3: Implement `db.rs`, `blobs.rs`, `auth.rs`, `routes.rs`, `ws.rs`, `lib.rs`, and `main.rs`**

- `db.rs`: Auto-run SQLite migrations on startup. Store only opaque `pubkey_hash`, `verifying_key_bytes`, `repo_id`, `role`, `epoch`, `seq`, and opaque ciphertext bytes. Enforce `expected_seq` inside SQLite transactions for manifest and social event CAS.
- `auth.rs`: Issue 32-byte random single-use challenge nonce (`TTL 60s`), verify Hybrid PQC signature (`domain = "netground-v1-auth-challenge"`) against registered `HybridVerifyingKey`, return signed/opaque session bearer token.
- `routes.rs`: Verify `verify_epoch_bundle` on `create_repo` and `push_epoch`, update `repo_members` table atomically from the verified `EpochBundle`, enforce `Role::{Admin, Member}` for writes (`ReadOnly` gets `403` on writes, allowed on reads/WS), enforce active membership on all repo endpoints.
- `ws.rs`: Authenticate bearer token + active repo membership before upgrading WebSocket; broadcast lightweight JSON `{"repo_id": "...", "kind": "manifest"|"social", "seq": N}` signals (zero plaintext).

- [x] **Step 4: Run tests to verify pass**

Run: `cargo test -p ng-server`
Expected: PASS.

- [x] **Step 5: Commit**

```powershell
git add crates/ng-server/
git commit -m "feat(ng-server): implement single-binary zero-knowledge server with PQC auth and CAS"
```

---

### Task 8: Unified Core Orchestrator, Vault, Strict Mode Hook & `.ngbak` Cold Backup (`ng-core`)

**Files:**
- Modify: `crates/ng-core/src/lib.rs`
- Create: `crates/ng-core/src/vault.rs`
- Create: `crates/ng-core/src/approval.rs`
- Create: `crates/ng-core/src/store.rs`
- Create: `crates/ng-core/src/backup.rs`
- Create: `crates/ng-core/tests/cold_backup.rs`

**Interfaces:**
- Consumes: All interfaces from `ng-crypto`, `ng-vcs`, `ng-social`, `ng-sync`.
- Produces:
  - `pub trait SecretVault: Send + Sync` (`store_device_identity`, `load_device_identity`, `store_root_public`, `load_root_public`) with `OsKeyringVault` (`keyring`) and `MemoryVault` (tests).
  - `pub enum ApprovalAction { Push { repo_name: String, message: Option<String> }, SendPing { repo_name: String, preview: String }, RestoreBackup { repo_name: String }, AdminEpochChange { repo_name: String, summary: String } }`
  - `#[async_trait] pub trait HumanApprovalGate: Send + Sync { async fn request_approval(&self, action: &ApprovalAction) -> Result<bool, CoreError>; }`
  - `pub struct NetgroundClient<T: SyncTransport>` with high-level methods:
    - `init_identity`, `export_recovery_kit`
    - `init_repo(path, repo_name, policy)`, `invite_member`, `revoke_member`, `verify_safety_number`
    - `clone_repo(repo_id, dest_path)`
    - `push(path, ping_message: Option<String>) -> Result<PushReceipt, CoreError>` (checks `policy.strict_human_presence` and invokes `HumanApprovalGate` before signing when enabled!)
    - `fetch(path)`, `pull(path)`
    - `send_ping(path, message, commit_oid)`, `read_feed(path) -> Result<Vec<DecryptedFeedItem>, CoreError>`
    - `create_server_snapshot(path, label)`, `list_server_snapshots(path)`
    - `export_cold_backup(path, out_file: &Path) -> Result<BackupSummary, CoreError>`
    - `restore_cold_backup(backup_file: &Path, recovery_kit_bytes: &[u8], passphrase: &str, dest_dir: &Path) -> Result<RestoredRepoSummary, CoreError>`

- [x] **Step 1: Write failing tests covering Review Focus #4 (corrupted/wrong-passphrase/non-member `.ngbak` rejection + offline active-member restore) and Strict Mode gate enforcement**

Create `crates/ng-core/tests/cold_backup.rs`:
```rust
#[tokio::test]
async fn cold_backup_rejects_corruption_and_wrong_keys_and_restores_offline_for_any_active_member() {
    // 1. Create repo with Alice (Admin) and Bob (Member), commit code + send "knk güncelledim" ping
    // 2. Alice exports encrypted, PQC-signed archive to temp `repo.ngbak`
    // 3. Bit-flip 1 byte inside `repo.ngbak` -> restore_cold_backup MUST return Err(CoreError::BackupIntegrityFailed) and leave dest_dir untouched
    // 4. Wrong passphrase on valid `repo.ngbak` -> Err(CoreError::Crypto(CryptoError::RecoveryDecryptFailed))
    // 5. Outsider Charlie's Recovery Kit -> Err(CoreError::NotAuthorizedInBackup)
    // 6. Bob's valid Recovery Kit (with NO server running at all) -> Ok, restores full Git repo + "knk güncelledim" ping
}

#[tokio::test]
async fn strict_mode_blocks_push_when_approval_gate_denies() {
    // Enable strict_human_presence = true, inject DenyAllGate -> client.push(...) MUST return Err(CoreError::ApprovalDenied) without touching transport
}
```

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-core --test cold_backup`
Expected: FAIL.

- [x] **Step 3: Implement `vault.rs`, `approval.rs`, `store.rs`, `backup.rs`, and `lib.rs`**

- `backup.rs`: `.ngbak` binary format = magic `b"NGBAK001"` + `postcard`-encoded `ColdBackupArchive { epochs, latest_manifest, social_events, chunks, archive_signature }` signed with the exporter's Hybrid PQC key; `restore_cold_backup` verifies signature + epoch chain + decrypts via the caller's `RecoveryKit` Root Recovery KEM into a staging temp directory and atomically moves into `dest_dir` only after full verification passes.
- `lib.rs`: Wire `NetgroundClient` end-to-end across `ng-crypto`, `ng-vcs`, `ng-social`, and `ng-sync`.

- [x] **Step 4: Run tests to verify pass**

Run: `cargo test -p ng-core`
Expected: PASS.

- [x] **Step 5: Commit**

```powershell
git add crates/ng-core/
git commit -m "feat(ng-core): add unified client, vault, strict-mode gate and .ngbak cold backups"
```

---

### Task 9: Developer CLI (`ng-cli`) & Full Two-Developer Zero-Knowledge Leak Audit

**Files:**
- Modify: `crates/ng-cli/src/main.rs`
- Create: `crates/ng-cli/src/commands.rs`
- Create: `crates/ng-cli/src/tty_gate.rs`
- Create: `crates/ng-cli/tests/e2e_zero_knowledge.rs`

**Interfaces:**
- Consumes: `NetgroundClient`, `OsKeyringVault`, `HumanApprovalGate`, `ApprovalAction` (`ng-core`), `HttpWsTransport` (`ng-sync`), `build_router` (`ng-server` in e2e tests).
- Produces: Executable `ng` CLI supporting:
  - `ng identity init --server <url> [--invite-code <code>]`
  - `ng identity export-bundle --out <path>` / `ng identity export-recovery --out <path>`
  - `ng repo init <name> [--social-history from-join|full] [--code-history full|fresh-baseline] [--strict]`
  - `ng repo policy [--social-history from-join|full] [--code-history full|fresh-baseline] [--strict on|off]`
  - `ng invite <member-bundle-path> --role admin|member|read-only`
  - `ng verify <member-bundle-path>` (prints Safety Number)
  - `ng clone <repo-id> <dir>`
  - `ng push [-m "knk güncelledim haberin olsun"]`
  - `ng fetch` / `ng pull`
  - `ng ping <message> [--commit <oid>]`
  - `ng feed`
  - `ng member revoke <pubkey-hash>`
  - `ng backup snapshot [--label <text>]` / `ng backup export --out <file.ngbak>` / `ng backup restore <file.ngbak> --recovery <kit> --to <dir>`

- [x] **Step 1: Write failing full E2E test including Review Focus #5 (Zero-Knowledge server leak scan)**

Create `crates/ng-cli/tests/e2e_zero_knowledge.rs`:
```rust
#[tokio::test]
async fn two_developers_collaborate_and_server_stores_zero_plaintext() {
    // 1. Launch live ng-server in temp directory (SQLite DB + blob_dir)
    // 2. Alice initializes identity & repo "SuperGizliProje" with branch "secret-feature-branch"
    // 3. Alice invites Bob, both compute identical Safety Number
    // 4. Alice writes file `gizli_algoritma.rs` containing `const TOP_SECRET_KEY: &str = "KUANTUM-999";`, commits with "ilk gizli commit"
    // 5. Alice runs push with ping: "knk auth tarafini guncelledim haberin olsun"
    // 6. Bob clones/fetches, reads feed -> sees exact ping + commit + file content
    // 7. Bob edits file, pushes with ping: "eyw knk ben de testi ekledim", Alice pulls -> sees Bob's commit & ping
    // 8. ZERO-KNOWLEDGE AUDIT (Review Focus #5): Read raw bytes of SQLite DB file + every file in blob_dir.
    //    Assert NONE of the following substrings appear anywhere on the server:
    //    ["SuperGizliProje", "secret-feature-branch", "gizli_algoritma.rs", "KUANTUM-999",
    //     "ilk gizli commit", "knk auth tarafini guncelledim", "eyw knk ben de testi ekledim"]
}
```

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-cli --test e2e_zero_knowledge`
Expected: FAIL.

- [x] **Step 3: Implement `main.rs`, `commands.rs`, and `tty_gate.rs`**

Wire `clap` subcommands cleanly to `NetgroundClient`, display friendly formatted output for `ng feed` (showing author, relative timestamp, short commit OID, `"knk güncelledim"` message, and `state_root_fingerprint`), and implement `TtyApprovalGate` prompting explicitly on stdin when `strict_human_presence` is enabled.

- [x] **Step 4: Run full workspace test suite**

Run: `cargo test --workspace`
Expected: PASS (all unit, integration, crypto vector, CAS/revocation, cold-backup, and E2E zero-knowledge audit tests green).

- [x] **Step 5: Commit**

```powershell
git add crates/ng-cli/
git commit -m "feat(ng-cli): add ng CLI and end-to-end zero-knowledge audit suite"
```
