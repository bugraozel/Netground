# Phase 4E-3 — Task 26 Design Specification
**Date:** 2026-12-29
**Status:** Draft for owner review (NO implementation started)
**Branch:** `2026-12-26-phase4c-desktop`
**Prerequisites:** Phase 4E Tasks 19–25 (local verification complete); Phase 4D/18C external release gates remain open separately.
**Scope:** Task 26 (`4E-3`) — Invite Expiry/Revocation/Audit (26A), Cryptographic Private Channels (26B), Encrypted Attachments & Images (26C), and Personal Profile/Avatar/Notification Preferences (26D).

> **Hard Confidentiality Rule:** No UI surface may label a feature "private", "expiring", "revoked", or "encrypted attachment" until its signed authorization, key-rotation, blind-node, offline-replay, and cold-backup recovery tests pass.

---

## Existing Primitives Reused (Grounded in Current Codebase)

- **`crates/ng-crypto/src/envelope.rs`:** `AadContext { protocol_version, repo_id, epoch, object_type }`, CMT-4 key-committing `XChaCha20-Poly1305` `EncryptedEnvelope`, X-Wing (`X25519 + ML-KEM-768`) `WrappedKeySlot`. Existing `ObjectType` discriminants `1..=12` are **immutable**:
  - `1 BlobChunk`, `2 RepoManifest`, `3 SocialEvent`, `4 KeyBag`, `5 ColdBackup`, `6 AuditLog`, `7 ProjectProfiles`, `8 ProjectProfileRequest`, `9 ChatModeration`, `10 ProjectTaskLabels`, `11 ProjectChatChannels`, `12 LocalConversation`.
  - New Task 26 discriminants start at **`13`** (additive only, never renumbered).
- **`crates/ng-crypto/src/membership.rs`:** `EpochBundle` (hybrid `Ed25519 + ML-DSA-65` signed, hash-chained via `prev_transition_hash`), `Role::{Admin, Member, ReadOnly, Moderator}`, `RepoPolicy`, `MemberEntry`, `SocialHistoryPolicy::{Full, FromJoin}`.
- **`crates/ng-core/src/lib.rs`:** `MemberInviteBundle { user_public, device_public }` (out-of-band public identity exchange).
- **`crates/ng-core/src/backup.rs`:** `ColdBackupArchiveV2` (`NGBAK002`, `COLD_BACKUP_V2_LIMIT = 512 MiB`, `ArchivedRecord::{Epoch, Control, BlobPage, Profiles}`). `postcard` is non-self-describing: new archive shapes require a new magic/version header (`NGBAK003`) while preserving `v1` and `v2` read compatibility.
- **`crates/ng-p2p/src/protocol.rs` & `policy.rs`:** `PeerTicketPayload` (`ngp2p1:`, carries `addr`, `repo_id`, `epoch0_hash`), `MAX_CONTROL_RPC_BYTES = 1 MiB`, `MAX_BLOB_RPC_BYTES = 12 MiB`, `MAX_CHUNK_ENVELOPE_BYTES = 1 MiB + 64 KiB`, `MAX_BLOBS_PER_PAGE = 8`, `PinningPolicy::{Allowlist, OpenWithQuota}` (default `max_repos = 64`, `max_repo_bytes = 256 MiB`, `max_total_bytes = 2 GiB`).
- **`crates/ng-vcs/src/chunks.rs`:** `MAX_CHUNK_BYTES = 1 MiB`.
- **`crates/ng-social/src/events.rs`:** `SocialEventKind` & `role_allows_event`.
- **`apps/ng-desktop/src/backend.rs`:** `DesktopBackend` routing per repository across `RepoSyncMode::{Server, P2p}`.

---

## 26A — Invite Expiry, Revocation & Audit

### Problem
Today, `PeerTicketPayload` (`ngp2p1:`) is a reusable peer address/pin hint, and `MemberInviteBundle` only exchanges a prospective member's public keys. Admission happens when an `Admin` signs a new `EpochBundle`, with no explicit expiry window, audience binding, single-use grant ID, revocation record for leaked unused invites, or dedicated invite audit trail.

### Design
1. **Strict Separation of Transport vs. Authorization**
   - `PeerTicketPayload` remains **transport + clone-pinning only** (`addr`, `repo_id`, `epoch0_hash`). Copying a ticket never grants access by itself.
   - Introduce `SignedInviteGrant` (signed with `Admin`'s hybrid keypair under domain `b"netground-v1-invite-grant"` and authenticated with new `ObjectType::InviteGrant = 13`):
     - `invite_id: Uuid` (unique grant identifier)
     - `repo_id: Uuid`, `epoch_issued: u64`
     - `role: Role` (forbids `Admin` unless explicit confirmation flag is set by an existing `Admin`)
     - `audience_pubkey_hash: Option<[u8; 32]>` (`Some(hash)` binds to a specific `MemberInviteBundle`; `None` is only allowed for explicitly labeled single-use open invites — default is audience-bound)
     - `created_at_unix: i64`, `expires_at_unix: i64` (bounded max TTL, e.g., 30 days)
     - `max_uses: u32` (default `1`)
     - `issuer_pubkey_hash: [u8; 32]`, `signature: HybridSignature`
2. **Revocation & Admission Rules**
   - Introduce `InviteRevocation` (signed by `Admin`, `ObjectType::InviteRevocation = 14`): `{ repo_id, invite_id, epoch, revoked_at_unix, reason_code, issuer_pubkey_hash, signature }`.
   - **Unused / leaked invite:** Revoking `invite_id` prevents admission at both `ng-server` and P2P `Admin` verification gates. On acceptance, `Admin` records `invite_id` as consumed inside the signed transition metadata (or project invite ledger) so replay fails deterministically even if two devices see the same grant concurrently.
   - **Clock & expiry discipline:** Expiry is checked at admission time by the accepting `Admin` / `ng-server` (for hosted admission) AND re-checked against `expires_at_unix` when verifying new claims. In serverless P2P, an offline peer cannot magically invalidate an already-broadcast grant before syncing the `InviteRevocation` or a newer `EpochBundle`; UI must display this honestly.
   - **Already-admitted member:** Revoking an invite does **NOT** remove a member who already joined. Removing an admitted member still requires standard `EpochBundle` rotation (`epoch + 1`) with fresh `VcsEpochKey` / `SocialEpochKey`.
3. **Encrypted Invite Audit Trail**
   - Store encrypted invite lifecycle events (`Issued`, `Accepted`, `ExpiredRejected`, `Revoked`, `ReplayRejected`) inside the project's encrypted log (with `AadContext` bound to `repo_id` and `epoch`) AND mirror local actor/outcome summaries into the device-local audit store (never logging raw ticket secrets or plaintext tokens).
   - **Hosted & P2P enforcement:** `ng-server` rejects expired/revoked invite IDs blindly using public signed records; `ng-seed` remains completely blind (stores/relays signed `InviteGrant`/`InviteRevocation` envelopes without interpreting names or roles beyond admin signature verification).

### Non-Claims / Threat Boundary
- A leaked `PeerTicketPayload` exposes node address and `epoch0_hash` (not plaintext data or membership).
- A revoked unused invite cannot stop a malicious already-admitted member from keeping data they previously decrypted; only key rotation protects *future* writes.

---

## 26B — Private Channels with Real Cryptographic Key Rotation

### Problem
Hiding a channel in the UI under the shared project `SocialEpochKey` is **not** confidentiality: any project member holding `SocialEpochKey` can decrypt every channel message in that epoch.

### Design
1. **New Cryptographic Objects (Additive `ObjectType >= 15`)**
   - `ObjectType::ChannelEpochBundle = 15`
   - `ObjectType::ChannelMessage = 16`
   - `ObjectType::ChannelHistoryBag = 17`
   - Allocate `ChannelId = String` (existing stable routing ID). Default system channels (`#genel`, `#sistem-olaylari`) remain project-scoped and never become private.
2. **`ChannelEpochBundle` & `ChannelEpochKey`**
   - Each private channel maintains an independent, monotonically increasing `channel_epoch: u64`, hash-chained via `prev_channel_transition_hash: Option<[u8; 32]>`, linked to a valid project `epoch` at signing time.
   - Fields:
     - `repo_id: Uuid`, `channel_id: String`, `channel_epoch: u64`, `prev_channel_transition_hash: Option<[u8; 32]>`
     - `project_epoch_ref: u64` (signer must be project `Admin`, or explicit channel owner granted by `Admin`)
     - `history_policy: SocialHistoryPolicy` (`FromJoin` default for private channels; `Full` optional)
     - `members: Vec<[u8; 32]>` (must be a subset of active project members at `project_epoch_ref`)
     - `channel_key_slots: Vec<WrappedKeySlot>` (32-byte `ChannelEpochKey` wrapped **exclusively** for active channel members' X-Wing `HybridKemPublicKey`s)
     - `channel_history_key_slots: Vec<WrappedKeySlot>` + `encrypted_history_bag: Option<EncryptedEnvelope>` (only wrapped for newly added members when `history_policy == Full`)
     - `author_pubkey_hash: [u8; 32]`, `signature: HybridSignature` (domain `b"netground-v1-channel-epoch"`)
3. **Key Rotation & Membership Transitions**
   - **Adding a member:** Creates `channel_epoch + 1` (re-keyed if `FromJoin`, so the new member cannot decrypt prior channel messages).
   - **Removing a member / project revocation:** Whenever a user leaves or is removed from the project (`EpochBundle` `epoch + 1`) OR removed from a private channel, every private channel containing that user rotates to `channel_epoch + 1` with a fresh random `ChannelEpochKey` excluding them.
   - **Message sealing:** Every message in a private channel is sealed with `ChannelEpochKey` using CMT-4 `EncryptedEnvelope` and `AadContext { protocol_version, repo_id, epoch: channel_epoch, object_type: ObjectType::ChannelMessage }` plus canonical length-prefixed `(channel_id, project_epoch_ref)` inside the signed payload / key derivation domain (`blake3::derive_key("netground-v1-channel-msg", len_prefixed(channel_id) || channel_epoch_be)`). Non-members see opaque metadata (`channel_id` optional/redacted behind opaque hash in public catalog — never leaking channel title or topic to non-members unless opted in as `discoverable`).
4. **Blind Node & Backup Compatibility**
   - **Blind `ng-seed` / `ng-server`:** Verify only the hybrid signature chain of `ChannelEpochBundle` and per-device sender membership against the latest verified `EpochBundle` + `ChannelEpochBundle`. Zero access to `ChannelEpochKey` or message plaintext.
   - **Cold Backup (`NGBAK003`):** Introduce `ColdBackupArchiveV3` extending `V2` with `channel_epochs: Vec<ChannelEpochBundle>` and private channel journal entries, while keeping `NGBAK001` and `NGBAK002` read-only compatible. Restoring `NGBAK003` offline with a member's `RecoveryKit` decrypts **only** the private channels for which that identity holds valid `WrappedKeySlot`s.
5. **Older-Client Behavior (Zero Silent Downgrade)**
   - Older clients (Tasks 19–25) do not recognize `ObjectType::ChannelEpochBundle`/`ChannelMessage`. Private messages are **never** duplicated into `SocialEventKind::ChatNote`. Older clients simply skip/display an opaque unsupported-record indicator and **cannot** downgrade a private channel to project-wide encryption.

### Threat Model Caveat
- A removed member still retains any plaintext they already decrypted locally before rotation.
- Channel existence/message count/timing metadata may remain visible to blind relays and project peers unless traffic padding/opaque channel IDs are used; UI must not claim traffic-analysis anonymity.

---

## 26C — Encrypted Attachments & Images

### Problem
Developers and non-coders frequently share screenshots, logs, and small assets in chat and work cards. Today there is no encrypted binary attachment pipeline outside Git objects.

### Design
1. **Storage & Wire Reuse**
   - Allocate `ObjectType::AttachmentBlob = 18`.
   - Split plaintext attachments into chunks up to `MAX_CHUNK_BYTES = 1 MiB` (reusing `ng-vcs` chunking rules), encrypt each chunk with CMT-4 `XChaCha20-Poly1305` under the target scope's key (`SocialEpochKey` for standard channels, `ChannelEpochKey` for private channels — **never** project key for private-channel attachments!).
   - Store content-addressed by `ciphertext_hash` in both `ng-server` and `ng-p2p`/`ng-seed` (`p2p-blobs/<repo_id>/<hex_ciphertext_hash>.bin`), reusing `MAX_CHUNK_ENVELOPE_BYTES = 1 MiB + 64 KiB`, `MAX_BLOBS_PER_PAGE = 8`, and `MAX_BLOB_RPC_BYTES = 12 MiB`.
2. **Signed Attachment Metadata**
   - Attach metadata inside the signed message/work-card envelope:
     - `attachment_id: Uuid`
     - `channel_id: String` (bound to AAD / scope key)
     - `display_name: String` (sanitized: strip path separators, control chars, bidi overrides, Windows reserved names, max 128 chars)
     - `plaintext_blake3: [u8; 32]` (verified after decryption before rendering/saving)
     - `byte_len: u64`
     - `sniffed_mime: AllowedMime` (magic-byte sniffed on ingest AND re-verified on decode; never trust sender extension or claimed MIME)
     - `chunk_refs: Vec<([u8; 32], [u8; 32])>` (`(blob_id, ciphertext_hash)` pairs)
3. **Strict Quotas & DoS Protection**
   - Default caps (configurable per server/seed policy):
     - `MAX_ATTACHMENT_BYTES = 16 MiB` per file
     - `MAX_ATTACHMENTS_PER_MESSAGE = 4`
     - Accounted directly against `PinningPolicy::OpenWithQuota` (`max_repo_bytes`, `max_total_bytes`) on `ng-seed` and equivalent repo quotas on `ng-server`.
   - Reject attachment chunks whose declared size exceeds `MAX_ATTACHMENT_BYTES` or whose total encrypted bytes breach quota **before** full decryption/persistence.
4. **Safe Preview & Download Allowlist**
   - **Inline preview allowlist (rendered strictly via memory blob URL or sanitized canvas/raster decode):** `image/png`, `image/jpeg`, `image/webp`.
   - **Explicitly blocked from inline execution/rendering:** `image/svg+xml`, HTML, JS, PDF scripting, executables. SVG and all other types show only a neutral download card with filename, verified size, and MIME.
   - **Zero automatic shell-open:** Downloading writes to a user-chosen path (via native save dialog, never overwriting existing files silently) without launching the OS handler.
5. **Offline Sync & Cold Backup**
   - Pending attachments stay queued locally in the encrypted store until P2P sync / hosted upload completes, with truthful pending/uploaded status.
   - `ColdBackupArchiveV3` includes deduplicated attachment chunk entries up to `COLD_BACKUP_V2_LIMIT` (or explicit attachment-skip option with clear warning if an archive would exceed the cap).

---

## 26D — Personal Profile, Avatar & Notification Preferences

### Design
1. **Device-Local Preferences (Zero Network / Zero Protocol Change)**
   - Stored in local desktop preferences per identity (and per project where relevant):
     - Favorite/pinned channels (client-side ordering, independent of admin channel positions)
     - Custom keyboard shortcuts (conflict-checked against reserved shortcuts `Ctrl+K`, `Ctrl+F`, `Escape`, `Shift+F10`)
     - Notification rules (`All`, `MentionsOnly`, `Muted` per channel, plus existing DND) and optional local synthesized/bundled sound toggle (zero external audio URLs, respecting OS/reduced-motion preferences)
2. **Optional Signed Raster Avatars**
   - Stored as a bounded encrypted profile blob (`ObjectType::ProfileAvatar = 19`):
     - Magic-byte verified `PNG` / `JPEG` / `WebP` only (zero SVG, zero remote URLs!)
     - Re-encoded / stripped of EXIF & metadata client-side before encryption
     - Hard limits: `MAX_AVATAR_BYTES = 256 KiB`, `MAX_AVATAR_DIM = 512×512 px`
   - Referenced by `blake3` digest inside the existing signed project profile update so avatars propagate seamlessly in both Hosted and P2P modes without allowing spoofing across members.
3. **Honest Presence Rule**
   - **Zero fabricated online indicators.** Only display actual verified local/peer signals (e.g., active gossip/QUIC session connected in the last `N` seconds, or last verified event timestamp as "Son etkinlik: …"). Never show a green "Online" dot on a disconnected or hosted-idle member.

---

## Compatibility Matrix

| Feature | Hosted (`ng-server`) | P2P (`ng-p2p` + `ng-seed`) | Older Clients (Tasks 19–25) | Backup Format |
|---|---|---|---|---|
| 26A Invite Expiry / Revocation / Audit | Enforced blindly by server + admin | Enforced by admin on admission; sync-gated offline | Ignore unknown `InviteGrant`/`Revocation`; existing `EpochBundle` still works | `NGBAK003` (keeps `v1`/`v2` read) |
| 26B Private Channels | Blind signature verification + relay | Blind signature verification + relay | Opaque/unreadable; zero downgrade to project key | `NGBAK003` (selective restore by key slot) |
| 26C Encrypted Attachments | Content-addressed blob quota | `ciphertext_hash` paginated blobs + `PinningPolicy` | Unknown record ignored; zero crash | `NGBAK003` (bounded/optional skip) |
| 26D Local Prefs & Raster Avatar | Local prefs stay local; avatar signed blob | Same | Local prefs unaffected; avatar omitted gracefully | Avatar optional in `NGBAK003` |

---

## Non-Goals (Out of Scope for Task 26)
- Voice/video calls, WebRTC SFU, screen sharing
- Bot store / third-party plugin marketplace
- Public social discovery / cross-org directory
- Mobile / browser web client
- Blockchain, tokenomics, payments, or Phase 5 Pro/`license.nglic` DRM
- Claims of metadata/traffic-analysis anonymity against network observers

---

## Phased Implementation Order & Mandatory Acceptance Gates

1. **26A — Invite Lifecycle:**
   - Red/green unit tests for expired, wrong-audience, replayed, revoked, and non-admin-signed `SignedInviteGrant` / `InviteRevocation`.
   - Hosted + loopback P2P two-identity E2E + Windows Sandbox UI check + encrypted audit verification.
2. **26B — Private Channels:**
   - Unit & integration tests proving non-members and removed members **cannot** decrypt new messages (nor prior messages under `FromJoin`), `AadContext`/domain separation rejects cross-channel ciphertext transplant, blind `ng-seed`/`ng-server` hold zero plaintext, older clients never downgrade, and `NGBAK003` restores only authorized channels offline.
   - 3-account (Admin / Member-in / Member-out) offline Windows Sandbox check.
3. **26C — Encrypted Attachments:**
   - Tests for >1 MiB multi-chunk upload/download, `plaintext_blake3` tamper rejection, spoofed MIME & SVG inline-block, quota enforcement on `ng-seed` & `ng-server`, private-channel key binding, path-traversal filename rejection, and cold-backup roundtrip.
   - Offline Windows Sandbox check for image preview + safe save dialog.
4. **26D — Profile, Avatar & Preferences:**
   - Tests for oversized/EXIF/SVG avatar rejection, shortcut conflict check, favorite persistence across restart, honest presence labels, 9-locale `i18n.mjs`, `ui_static_audit`, and narrow `1024×680` layout checks.

Each sub-phase (26A → 26B → 26C → 26D) ships on its own reviewable increment with `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, targeted + full regression suites, and updated evidence logs before moving to the next.
