# Netground Phase 3.1 — Git Data Safety, True FreshBaseline Privacy, Versioned `repo.bin` & Remote HTTPS Enforcement Plan

> Tamamlandı. Kutular, main dalındaki teslim edilen kapsamı geriye dönük gösterir. Geçmişteki test çalıştırma sırasının kaydı değildir.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Harden Netground's post-quantum end-to-end encrypted software development platform before Phase 4 P2P by eliminating 4 critical safety, privacy, migration, and transport gaps: safe non-destructive `pull`/`checkout` with dirty-worktree protection & rollback, true history-free orphan `FreshBaseline`, versioned `.netground/repo.bin` (`v1` legacy fallback + `v2` magic header), and default HTTPS enforcement for non-loopback servers.

**Architecture:** Hardens `ng-vcs` (safe fast-forward/rollback checkout + orphan baseline snapshot builder), `ng-core` (versioned `repo.bin` codec with `RepoSyncMode`, safe `pull` refusing destructive overwrites, orphan `FreshBaseline` pack export), `ng-sync`/`ng-cli`/`ng-desktop` (remote HTTPS enforcement with explicit local/dev opt-in, plus clear conflict/dirty-worktree UX in CLI and desktop).

**Tech Stack:** Rust (2021 edition), `gix`, `postcard`, `ng-crypto`, `ng-vcs`, `ng-sync`, `ng-core`, `ng-cli`, `apps/ng-desktop` (Tauri 2, zero Node.js).

**Spec:** [docs/superpowers/specs/2026-12-24-netground-design.md](../specs/2026-12-24-netground-design.md) (§9.2 Faz 3.1) and [docs/superpowers/specs/2026-12-25-netground-p2p-phase4-design.md](../specs/2026-12-25-netground-p2p-phase4-design.md) (§3.1, §3.2)

## Global Constraints

- Pure-Rust build with ZERO Node.js dependencies; `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, and `cargo build -p ng-desktop` must all exit `0` with 0 warnings.
- Zero regressions across all existing Phase 1–3 tests (183+ passing tests).
- Zero data loss on `pull`: NEVER overwrite modified, deleted, or colliding untracked local files; NEVER silently discard divergent local commits; NEVER leave the worktree half-written if checkout fails mid-way (atomic rollback to pre-pull state).
- True `FreshBaseline` confidentiality: a newly invited member joining at a `FreshBaseline` epoch must NOT receive prior Git commit objects, parent pointers, commit messages, or old refs/tags inside the baseline pack — only a single parentless orphan baseline commit containing the current tree snapshot.
- Real `postcard` backward compatibility: `LocalRepoState` in `.netground/repo.bin` MUST NOT rely on `#[serde(default)]` with `postcard`; old `v1` binary files written by Phases 1–3 must deserialize identically and upgrade cleanly to `v2` (`b"NGRS" || 2u8`) on next save.
- Remote transport security: non-loopback server URLs (`host` not `127.0.0.1`, `localhost`, or `[::1]`) MUST reject `http://` by default unless explicit developer opt-in (`allow_insecure_http`) is passed.

## Review Focus

1. **Dirty worktree & untracked-file overwrite on `pull`:** Local modified file, local deleted tracked file, or an untracked file colliding with an incoming remote path must cause `pull` to abort BEFORE mutating any worktree file, returning a structured error listing the blocking paths. *(Tested in Task 1)*
2. **Divergent local commit & mid-checkout rollback on `pull`:** When local `HEAD` is NOT an ancestor of the incoming remote target commit (diverged history), `pull` must refuse fast-forward and keep local `HEAD` and files intact (while still updating remote tracking refs/objects safely); and if a write fails mid-checkout (e.g., symlink/permission collision), previously written files must roll back cleanly. *(Tested in Task 1)*
3. **`FreshBaseline` zero-history-leak verification:** Create a repo with 3 commits containing a secret phrase in commit #1 (`"TOP_SECRET_V1"`), remove it in commit #3, rotate to `epoch 1` with `CodeHistoryPolicy::FreshBaseline`, and clone as a newly invited member — assert the new member's cloned `.git` object store has **1 commit (0 parents)** and ZERO occurrences of `"TOP_SECRET_V1"` or old commit OIDs anywhere in the decrypted pack or `.git` objects. *(Tested in Task 2)*
4. **Legacy `v1` `.netground/repo.bin` migration under `postcard`:** Serialize a genuine legacy `LocalRepoStateV1` byte payload (no magic header, no `sync_mode` field) to `.netground/repo.bin`, load it via `load_repo_state`, verify `sync_mode == RepoSyncMode::Server` and all epochs/pins/social events match bit-for-bit, save back, and verify magic header `b"NGRS\x02"` roundtrips cleanly. *(Tested in Task 3)*
5. **Non-loopback `http://` rejection across `ng-sync`, `ng-cli`, and `ng-desktop`:** `http://127.0.0.1:8443`, `http://localhost:8443`, and `http://[::1]:8443` continue to work out of the box, while `http://example.com:8443` or `http://192.168.1.50:8443` is rejected by default with a clear HTTPS-required error unless explicit opt-in is enabled. *(Tested in Task 4)*

---

## Tasks

---

### Task 1: Safe `pull` / `checkout` — Dirty Check, Fast-Forward Guard, Deleted-File Cleanup & Atomic Rollback (`crates/ng-vcs`, `crates/ng-core`, `apps/ng-desktop`)

**Files:**
- Modify: `crates/ng-vcs/src/git_bridge.rs`
- Modify: `crates/ng-vcs/src/lib.rs`
- Modify: `crates/ng-vcs/src/error.rs` (add structured `DirtyWorktree`, `NonFastForward`, `UntrackedCollision` error variants)
- Modify: `crates/ng-vcs/tests/vcs_roundtrip.rs` (or create `crates/ng-vcs/tests/safe_checkout.rs`)
- Modify: `crates/ng-core/src/lib.rs` (`pull_into_state`, `clone_repo`)
- Modify: `crates/ng-core/tests/cold_backup.rs` (add safe-pull integration test)
- Modify: `apps/ng-desktop/ui/src/main.js` (surface structured pull conflict / dirty-worktree banner cleanly)

**Interfaces:**
- Consumes: `ng_vcs::inspect_repo_status`, `gix` commit ancestry walk.
- Produces:
  - `pub struct SafeCheckoutOptions { pub require_fast_forward: bool, pub allow_unborn_head: bool }`
  - `pub struct SafeCheckoutOutcome { pub previous_head: Option<String>, pub new_head: String, pub updated_files: usize, pub removed_files: usize }`
  - `pub fn checkout_ref_safely(repo_path: &Path, ref_name: &str, opts: SafeCheckoutOptions) -> Result<SafeCheckoutOutcome, VcsError>`
  - `pub fn restore_worktree_to_commit(repo_path: &Path, target_commit_oid: &str, create_safety_backup_commit: bool) -> Result<SafeCheckoutOutcome, VcsError>` *(pure-Rust 1-click Undo / Time Machine primitive: optionally snapshots dirty local edits onto a local recovery ref `refs/netground/undo/<timestamp>` before safely restoring the worktree to a verified previous commit so beginners & AI-assisted users can undo broken AI edits with zero data loss!)*
    - Step A: Inspect worktree status (`inspect_repo_status`); if `modified` or `deleted` is non-empty -> return `Err(VcsError::DirtyWorktree { paths })` BEFORE writing any file.
    - Step B: Load `HEAD` commit (if any) and target commit (`ref_name`). If `opts.require_fast_forward` and `HEAD` exists and `HEAD` is NOT an ancestor of `target` (and `HEAD != target`) -> return `Err(VcsError::NonFastForward { local_head, remote_head })` BEFORE touching worktree or `HEAD`.
    - Step C: Check every incoming target path for symlink components AND check whether any untracked file in the worktree collides with an incoming target path -> return `Err(VcsError::UntrackedCollision { paths })` BEFORE mutating anything.
    - Step D: Stage backup copies of files to be modified/removed in memory (bounded) or a temp journal inside `.netground/checkout-rollback/` and apply writes + removals of files tracked in old `HEAD` but absent from `target` (pruning now-empty directories safely without touching `.git`/`.netground`). If any filesystem error occurs mid-checkout, restore every modified/removed file and remove newly created files (atomic rollback) before returning `Err`.
    - Step E: Advance `HEAD` (symbolic branch ref if attached, e.g., `refs/heads/main`, or `HEAD`) to `target` commit OID.
  - Keep `checkout_ref_to_worktree` delegating to `checkout_ref_safely` (for clone / cold-restore where `allow_unborn_head: true`, `require_fast_forward: false`), while `NetgroundClient::pull_into_state` calls `checkout_ref_safely` with `require_fast_forward: true`!
  - Note: Also ensure `import_git_objects_bundle` during `fetch_into_state` does NOT clobber local `refs/heads/main` directly if local `HEAD` has diverged — import remote branch refs under `refs/remotes/origin/<branch>` (or keep `refs/heads/*` update gated on fast-forward check!) so diverged local commits are NEVER orphaned on `fetch` or `pull`!

- [x] **Step 1: Write failing tests in `crates/ng-vcs/tests/safe_checkout.rs` (covering Review Focus #1 & #2)**

Test:
1. Clean fast-forward checkout updates modified files, adds new files, removes files deleted in target commit, and advances `HEAD`.
2. Modified local tracked file -> `VcsError::DirtyWorktree`, file content untouched.
3. Deleted local tracked file -> `VcsError::DirtyWorktree`, worktree untouched.
4. Untracked file colliding with incoming target path -> `VcsError::UntrackedCollision`, untracked file untouched.
5. Divergent local commit (non-ancestor of target) -> `VcsError::NonFastForward`, local `HEAD` and files untouched.
6. Mid-checkout failure (e.g., colliding directory or symlink encountered on second file) rolls back first file cleanly.
7. `restore_worktree_to_commit` cleanly restores a prior verified commit, removes newly added files from the broken edit, and when `create_safety_backup_commit == true` saves dirty changes under `refs/netground/undo/<timestamp>` so nothing is lost.

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-vcs --test safe_checkout`
Expected: FAIL.

- [x] **Step 3: Implement `checkout_ref_safely`, update `pull_into_state` / `fetch_into_state` in `ng-core`, and surface clear Turkish dirty/diverged messages in `ng-desktop`**

Ensure all existing `ng-vcs`, `ng-core`, `ng-cli`, and `ng-desktop` tests continue to pass!

- [x] **Step 4: Run tests**

Run: `cargo test -p ng-vcs; cargo test -p ng-core; cargo test -p ng-cli; cargo test -p ng-desktop`
Expected: PASS.

- [x] **Step 5: Commit**

```powershell
git add crates/ng-vcs/ crates/ng-core/ apps/ng-desktop/
git commit -m "fix(vcs,core,desktop): enforce safe non-destructive pull with dirty check, fast-forward guard and rollback"
```

---

### Task 2: True History-Free Orphan `FreshBaseline` (`crates/ng-vcs`, `crates/ng-core`)

**Files:**
- Modify: `crates/ng-vcs/src/git_bridge.rs` (or `crates/ng-vcs/src/worktree.rs`)
- Modify: `crates/ng-vcs/src/lib.rs`
- Modify: `crates/ng-core/src/lib.rs` (`push_fresh_baseline_pack`)
- Modify: `crates/ng-core/tests/cold_backup.rs` (add Review Focus #3 test)

**Interfaces:**
- Consumes: `gix` tree/blob/commit object creation.
- Produces:
  - `pub fn export_fresh_baseline_bundle(repo_path: &Path, branch_ref: &str, commit_message: &str) -> Result<(Vec<u8>, BTreeMap<String, String>, HashSet<String>), VcsError>`
    - Reads ONLY the active `HEAD` commit's tree (or default branch's tree — ZERO parent commits, ZERO old tags, ZERO other historical branches).
    - Builds a single **parentless orphan `gix::objs::Commit`** pointing to that exact tree with neutral baseline metadata (`author/committer = "Netground Baseline <baseline@netground.local>"`, `message = "Fresh baseline snapshot"` — never copying prior commit messages or author history!).
    - Exports ONLY that single orphan commit + its reachable tree & blob objects into a bundle and returns `(bundle_bytes, { branch_ref -> orphan_oid }, exported_oids)` WITHOUT mutating the Admin's own local Git history (Admin keeps their full local history intact, while the encrypted pack under `next_vcs_key` contains zero prior commits!).
  - Update `NetgroundClient::push_fresh_baseline_pack` in `crates/ng-core/src/lib.rs` to call `export_fresh_baseline_bundle` instead of `export_git_objects_bundle(path, &HashSet::new())`!

- [x] **Step 1: Write failing test in `crates/ng-core/tests/cold_backup.rs` (Review Focus #3)**

Create a repo with 3 commits: commit 1 adds `secret.txt` containing `"TOP_SECRET_PRE_BASELINE_PAYLOAD"`, commit 2 edits `app.rs`, commit 3 deletes `secret.txt`. Rotate to `epoch 1` with `CodeHistoryPolicy::FreshBaseline` and invite Bob. Bob clones the repo:
- Assert Bob sees `app.rs` accurately and does NOT see `secret.txt`.
- Assert Bob's cloned repo `list_commit_history` has length **1** and `parents.is_empty()`.
- Assert scanning ALL decrypted blob/object bytes in Bob's `.git/objects` and downloaded pack finds **ZERO** occurrences of `"TOP_SECRET_PRE_BASELINE_PAYLOAD"` and **ZERO** old commit OIDs!

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-core --test cold_backup fresh_baseline_hides_prior_git_history`
Expected: FAIL (currently leaks old commits and `"TOP_SECRET_PRE_BASELINE_PAYLOAD"`).

- [x] **Step 3: Implement `export_fresh_baseline_bundle` in `ng-vcs` and wire it into `push_fresh_baseline_pack` in `ng-core`**

- [x] **Step 4: Run tests**

Run: `cargo test -p ng-vcs; cargo test -p ng-core`
Expected: PASS (all existing `fresh_baseline_*` tests + new zero-history-leak test!).

- [x] **Step 5: Commit**

```powershell
git add crates/ng-vcs/ crates/ng-core/
git commit -m "fix(vcs,core): export parentless orphan snapshot on FreshBaseline to prevent Git history leakage"
```

---

### Task 3: Versioned `.netground/repo.bin` (`v1` Legacy Fallback + `v2` Magic Header) & Local-First Identity Prep (`crates/ng-core`)

**Files:**
- Modify: `crates/ng-core/src/store.rs`
- Modify: `crates/ng-core/src/lib.rs`
- Create: `crates/ng-core/tests/repo_bin_migration.rs`

**Interfaces:**
- Consumes: `postcard`, `ng_crypto::{UserRootIdentity, DeviceIdentity}`, `SecretVault`, `LocalStore`.
- Produces:
  - `#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)] pub enum RepoSyncMode { #[default] Server, P2p }`
  - Versioned `repo.bin` binary envelope in `crates/ng-core/src/store.rs`:
    - `const REPO_STATE_MAGIC: &[u8; 4] = b"NGRS";`
    - `const REPO_STATE_VERSION: u8 = 2;`
    - `save_repo_state` writes `REPO_STATE_MAGIC || REPO_STATE_VERSION || postcard(LocalRepoStateV2)`.
    - `load_repo_state`: if bytes start with `REPO_STATE_MAGIC`, reads version byte (`2` -> `LocalRepoStateV2`; unknown version -> clear `CoreError::Store("unsupported repo.bin version ...")`); otherwise falls back cleanly to deserializing legacy `LocalRepoStateV1` (exact Phase 1–3 field layout, setting `sync_mode = RepoSyncMode::Server`)!
  - `#[serde(default)] pub sync_mode: RepoSyncMode` on JSON-encoded `RepoRegistryEntry` (`repos.json`).
  - `pub fn init_identity_local(vault: &Arc<dyn SecretVault>, state_dir: &Path) -> Result<(IdentityBundle, UserRootIdentity), CoreError>` and `pub fn load_or_create_p2p_node_seed(state_dir: &Path) -> Result<Zeroizing<[u8; 32]>, CoreError>` (`0o600` on Unix) ready for Phase 4A.

- [x] **Step 1: Write failing migration & local-identity tests in `crates/ng-core/tests/repo_bin_migration.rs` (Review Focus #4)**

Cover:
1. Exact legacy `v1` `postcard` payload (serialized without magic header and without `sync_mode`) loads via `load_repo_state` with `sync_mode == RepoSyncMode::Server` and identical epochs/pin/known_oids/manifest/social_events.
2. Saving via `save_repo_state` writes `b"NGRS\x02"` header and roundtrips both `RepoSyncMode::Server` and `RepoSyncMode::P2p`.
3. Unknown future version (`b"NGRS\x63"`) fails cleanly with a descriptive error instead of panicking or falling back to v1.
4. Legacy `repos.json` without `sync_mode` deserializes cleanly as `RepoSyncMode::Server`.
5. `init_identity_local` and `load_or_create_p2p_node_seed` work completely offline.

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-core --test repo_bin_migration`
Expected: FAIL.

- [x] **Step 3: Implement versioned `repo.bin` codec, `RepoSyncMode`, `init_identity_local`, and `load_or_create_p2p_node_seed`**

- [x] **Step 4: Run tests**

Run: `cargo test -p ng-core`
Expected: PASS.

- [x] **Step 5: Commit**

```powershell
git add crates/ng-core/
git commit -m "feat(ng-core): versioned repo.bin v1/v2 migration, RepoSyncMode and offline identity init"
```

---

### Task 4: Default Remote HTTPS Enforcement Across `ng-sync`, `ng-cli`, and `ng-desktop`

**Files:**
- Modify: `crates/ng-sync/src/http_ws.rs`
- Modify: `crates/ng-sync/src/lib.rs`
- Modify: `crates/ng-cli/src/commands.rs`
- Modify: `crates/ng-cli/src/main.rs`
- Modify: `apps/ng-desktop/src/backend.rs`
- Modify: `apps/ng-desktop/src/main.rs`
- Modify: `apps/ng-desktop/ui/src/main.js` (clear Turkish error hint if remote `http://` is attempted)
- Create/Update tests in `crates/ng-sync/tests/` (or unit tests in `http_ws.rs`) and `apps/ng-desktop/tests/desktop_backend.rs`

**Interfaces:**
- Produces:
  - `pub fn validate_server_url(raw: &str, allow_insecure_http: bool) -> Result<String, SyncError>` in `crates/ng-sync`:
    - Trims whitespace & trailing slashes; rejects empty host, whitespace/control chars, userinfo (`@`), query (`?`), or fragment (`#`).
    - Allows `https://` for any valid host.
    - Allows `http://` ONLY when the host is loopback (`127.0.0.1`, `localhost`, `[::1]`, or `127.x.x.x` IPv4 loopback) OR when `allow_insecure_http == true`.
    - Returns a clear `SyncError::InvalidUrl` message requiring `https://` for remote servers.
  - Wire `validate_server_url` into `HttpWsTransport::try_new` (keeping `HttpWsTransport::new` validating/safe or adding `try_new` used by `ng-cli` & `ng-desktop`), `ng-cli` (`--allow-insecure-http` explicit flag on `identity init` / config), and `DesktopBackend::normalize_server_url` / `apps/ng-desktop/src/main.rs::read_configured_server_url` (eliminating the duplicated loose URL parser!).

- [x] **Step 1: Write failing tests for `validate_server_url` (Review Focus #5)**

Assert:
- `http://127.0.0.1:8443`, `http://localhost:8443`, `http://[::1]:8443` -> `Ok`.
- `https://sync.team.dev`, `https://192.168.1.50:8443` -> `Ok`.
- `http://sync.team.dev`, `http://192.168.1.50:8443` with `allow_insecure_http = false` -> `Err` (HTTPS required).
- `http://192.168.1.50:8443` with `allow_insecure_http = true` -> `Ok`.
- `https://user:pass@sync.team.dev`, `https://sync.team.dev?a=1`, `https://sync.team.dev#frag`, `ftp://sync.team.dev` -> `Err`.

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-sync validate_server_url`
Expected: FAIL.

- [x] **Step 3: Implement `validate_server_url` and wire into `ng-sync`, `ng-cli`, and `ng-desktop`**

- [x] **Step 4: Run full workspace verification & native desktop build**

Run:
```powershell
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p ng-desktop
```
Expected: ALL FOUR commands exit `0` with 0 warnings!

- [x] **Step 5: Commit**

```powershell
git add crates/ng-sync/ crates/ng-cli/ apps/ng-desktop/
git commit -m "fix(sync,cli,desktop): enforce HTTPS for non-loopback server URLs by default"
```
