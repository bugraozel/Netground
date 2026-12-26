# Netground Phase 2 (Local MCP Server & AI Agent Integrations) Implementation Plan

> Tamamlandı. Kutular, main dalındaki teslim edilen kapsamı geriye dönük gösterir. Geçmişteki test çalıştırma sırasının kaydı değildir.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the local-only, policy-gated Netground MCP server (`ng-mcp`) and CLI integration so **Claude, Codex, Antigravity**, and any standard MCP client can inspect decrypted local repos/diffs/`"knk güncelledim"` team feeds and execute human-approved PQC-signed pushes, pings, and backups without breaking Zero-Knowledge server encryption.

**Architecture:** Adds pure-Rust status/diff/commit helpers to `ng-vcs`, introduces a new workspace crate `crates/ng-mcp` implementing a 4-tier per-agent/per-repo policy engine (`Read`, `Draft`, `WriteGuarded`, forbidden `Admin`), an AEAD-encrypted local audit log, a pure-Rust MCP JSON-RPC 2.0 router over `stdio` and loopback-only (`127.0.0.1`) bearer-authenticated HTTP/SSE, and wires `ng mcp serve|config|policy|audit` into `ng-cli`. All write actions pass through `ng_core::HumanApprovalGate` (which Phase 3 `ng-desktop` will plug its live modal into).

**Tech Stack:** Rust (2021 edition), existing workspace crates (`ng-crypto`, `ng-vcs`, `ng-social`, `ng-sync`, `ng-core`, `ng-cli`), `axum` (loopback HTTP/SSE), `serde_json` (JSON-RPC 2.0), `tokio`, `gix` (pure-Rust worktree diff & commit), `blake3`, `clap`.

**Spec:** [docs/superpowers/specs/2026-12-24-netground-design.md](../../specs/2026-12-24-netground-design.md) (§7.1–7.3, §9 Phase 2)

## Global Constraints

- Pure-Rust workspace targeting Windows (primary), Linux, and macOS with zero C-library build requirements (`cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --check`, `cargo test --workspace` all green).
- Zero-Knowledge server boundary remains intact: `ng-mcp` decrypts locally on the developer's machine and NEVER sends plaintext to `ng-server`.
- Local-only binding: `ng-mcp` runs exclusively over `stdio` (default) or loopback-only (`127.0.0.1` / `::1`) HTTP/SSE with a cryptographically random 256-bit per-session bearer token and strict anti-DNS-rebinding `Host`/`Origin` validation; binding to non-loopback addresses MUST fail at startup.
- Four-tier policy model (`Read`, `Draft`, `WriteGuarded`, `Admin`):
  - Default policy is deny-by-default for unlisted repos; explicitly granted repos default to `Read`.
  - `WriteGuarded` tools (`netground_commit_and_push`, `netground_send_ping`, `netground_backup_create`) ALWAYS require live `HumanApprovalGate` approval BEFORE signing or network I/O — even if `repo.policy.strict_human_presence == false`.
  - `Admin` operations (member invite/revoke, key rotation, recovery kit export) are NEVER exposed as MCP tools and `AgentTier::Admin` is hard-rejected if present in any policy config.
- Every MCP tool and resource invocation (allowed, approved, denied, or blocked by policy) MUST be recorded in an AEAD-encrypted local audit log (`<state_dir>/mcp_audit.log`) using `ng-crypto` CMT-4 `seal_envelope`.
- Exact V1 MCP surface (spec §7.2–7.3):
  - Tools (10): `netground_repo_list` (`Read`), `netground_repo_status` (`Read`), `netground_repo_diff` (`Read`), `netground_team_feed` (`Read`), `netground_fetch_updates` (`Read`), `netground_backup_list` (`Read`), `netground_draft_commit` (`Draft` — local Git commit only, zero network egress), `netground_commit_and_push` (`WriteGuarded`), `netground_send_ping` (`WriteGuarded`), `netground_backup_create` (`WriteGuarded`).
  - Resources (3): `netground://repos`, `netground://repo/{repo_id}/feed`, `netground://repo/{repo_id}/status`.
- Auto-config helpers support `claude`, `codex`, `antigravity`, and `generic` MCP clients via `ng mcp config --client <kind> [--write]` without embedding any private keys or passphrases.
- Automated tests MUST use `MemoryVault` and isolated temp directories (never touching the user's Windows Credential Manager or real Claude/Codex/Antigravity user config files).

## Review Focus

1. **Unlisted repo isolation & `Admin` escalation rejection:** Requesting any tool/resource on a repo not granted to the calling `agent_id`, or loading a hand-edited `mcp_policy.json` containing `"admin"`, MUST fail closed with `McpError::AccessDenied` / `McpError::InvalidPolicy` and log a `BlockedByPolicy` audit entry. *(Tested in Tasks 2 & 3)*
2. **`WriteGuarded` approval enforcement independent of repo Strict Mode:** Calling `netground_commit_and_push`, `netground_send_ping`, or `netground_backup_create` on a repo with `strict_human_presence = false` MUST STILL invoke `HumanApprovalGate` and abort before committing, signing, or contacting `ng-server` when denied. *(Tested in Tasks 3 & 6)*
3. **Loopback HTTP MCP network hardening:** Attempting to bind HTTP MCP to `0.0.0.0`, sending a missing/wrong bearer token, or sending a cross-origin `Origin: https://evil.example` / non-loopback `Host` header MUST be rejected (`startup error`, `401`, or `403`). *(Tested in Task 4)*
4. **Stdio framing resilience & stdout purity:** Malformed JSON, oversized frames (`> 2 MiB`), and unknown MCP methods MUST produce clean JSON-RPC 2.0 error responses without terminating the server loop, and zero non-protocol log output may touch stdout. *(Tested in Task 4)*
5. **Encrypted audit log confidentiality & tamper detection:** Scanning raw bytes of `<state_dir>/mcp_audit.log` after agent calls containing secret repo names and `"knk güncelledim"` previews MUST find zero plaintext occurrences, and bit-flipping any stored record MUST return `McpError::AuditIntegrityFailed` on read. *(Tested in Tasks 2 & 6)*

---

## File Structure

```text
Netground/
├── Cargo.toml                                      # Add "crates/ng-mcp" workspace member & dependency
├── crates/
│   ├── ng-vcs/
│   │   ├── src/
│   │   │   ├── lib.rs                              # Export inspect_repo_status, compute_repo_diff, create_worktree_commit
│   │   │   └── worktree.rs                         # Pure-Rust worktree status, bounded unified diff, safe commit builder
│   │   └── tests/
│   │       └── worktree_ops.rs                     # Status, diff, binary cap, and .git/.netground commit guard tests
│   ├── ng-mcp/
│   │   ├── Cargo.toml                              # Pure-Rust MCP crate (ng-crypto, ng-vcs, ng-social, ng-sync, ng-core, axum, serde_json, tokio)
│   │   ├── src/
│   │   │   ├── lib.rs                              # Public exports & McpError
│   │   │   ├── policy.rs                           # AgentTier, RepoGrant, McpPolicyStore, enforce_policy
│   │   │   ├── audit.rs                            # CMT-4 AEAD-encrypted append-only local audit log & reader
│   │   │   ├── router.rs                           # McpRouter implementing all 9 V1 tools & 3 V1 resources
│   │   │   ├── protocol.rs                         # JSON-RPC 2.0 & MCP 2025-03-26/2024-11-05 schemas & dispatcher
│   │   │   ├── transport_stdio.rs                  # Bounded newline-delimited stdio JSON-RPC loop
│   │   │   ├── transport_http.rs                   # Loopback-only Axum Streamable HTTP/SSE + bearer + Origin/Host guards
│   │   │   └── client_config.rs                    # Claude / Codex / Antigravity / Generic MCP config generators
│   │   └── tests/
│   │       ├── policy_and_audit.rs                 # Review Focus #1 & #5 tests
│   │       ├── router_tools.rs                     # Review Focus #1 & #2 tests across all 9 tools & 3 resources
│   │       └── transports.rs                       # Review Focus #3 & #4 tests (stdio & loopback HTTP)
│   └── ng-cli/
│       ├── Cargo.toml                              # Add ng-mcp dependency
│       ├── src/
│       │   └── commands.rs                         # Add `ng mcp serve|config|policy|audit` subcommands
│       └── tests/
│           └── e2e_mcp_agents.rs                   # Live MCP client <-> ng-mcp <-> ng-server E2E & zero-knowledge test
```

---

## Tasks

### Task 1: Pure-Rust Worktree Status, Bounded Unified Diff & Safe Commit Builder (`ng-vcs`)

**Files:**
- Create: `crates/ng-vcs/src/worktree.rs`
- Modify: `crates/ng-vcs/src/lib.rs`
- Create: `crates/ng-vcs/tests/worktree_ops.rs`

**Interfaces:**
- Consumes: `gix`, `validate_entry_name` / `ensure_no_symlink_components` (`crates/ng-vcs/src/git_bridge.rs`), `VcsError`.
- Produces:
  - `pub const MAX_DIFF_OUTPUT_BYTES: usize = 512 * 1024;` (512 KiB diff cap for AI agent context safety)
  - `pub struct RepoWorktreeStatus { pub head_branch: Option<String>, pub head_oid: Option<String>, pub modified: Vec<String>, pub added: Vec<String>, pub deleted: Vec<String>, pub untracked: Vec<String> }`
  - `pub fn inspect_repo_status(repo_path: &Path) -> Result<RepoWorktreeStatus, VcsError>`
  - `pub fn compute_repo_diff(repo_path: &Path, base_rev: Option<&str>, target_rev: Option<&str>) -> Result<String, VcsError>` (when both `None`, diffs `HEAD` vs current working tree; detects binary files via NUL-byte check and emits `"Binary files differ"` instead of raw bytes; truncates with explicit `\n... [diff truncated at 512 KiB]\n` marker if exceeded)
  - `pub fn create_worktree_commit(repo_path: &Path, message: &str, author_name: &str, author_email: &str, paths: Option<&[String]>) -> Result<(String, u32), VcsError>` (returns `(new_commit_oid_hex, changed_files_count)`; walks worktree skipping `.git` and `.netground` and rejecting symlink/invalid paths, builds canonical Git tree & commit via `gix`, advances current branch ref!)

- [x] **Step 1: Write failing tests in `crates/ng-vcs/tests/worktree_ops.rs`**

```rust
#[test]
fn status_diff_and_commit_roundtrip_in_pure_rust() {
    // 1. Init temp git repo, write src/lib.rs ("fn a() {}"), call create_worktree_commit("init", ...)
    // 2. Assert inspect_repo_status reports head_branch=Some("main"), head_oid=Some(oid1), clean lists
    // 3. Modify src/lib.rs ("fn a() { 1 }"), add notes.txt, write binary blob with NUL bytes
    // 4. Assert inspect_repo_status reports modified=["src/lib.rs"], untracked=["notes.txt", "bin.dat"]
    // 5. Assert compute_repo_diff(path, None, None) contains "-fn a() {}" and "+fn a() { 1 }" and "Binary files differ"
    // 6. Commit with create_worktree_commit("update", ..., None) -> returns (oid2, 3), head_oid == oid2
    // 7. Assert compute_repo_diff(path, Some(&oid1), Some(&oid2)) matches the commit diff
    // 8. Verify .netground/repo.bin is NEVER included in committed Git trees
}
```

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-vcs --test worktree_ops`
Expected: FAIL (missing `worktree` module).

- [x] **Step 3: Implement `crates/ng-vcs/src/worktree.rs` and export from `lib.rs`**

- Reuse `git_bridge`'s path validation (`pub(crate)`) to ensure `.git` and `.netground` are always skipped during worktree scans and symlink/reparse points or `..` paths passed in `paths` return `VcsError::InvalidPath`.
- Implement clean line-by-line unified diff (`--- a/<path>\n+++ b/<path>`) with `MAX_DIFF_OUTPUT_BYTES` cap and NUL-byte binary detection.
- Build sorted Git tree objects and commit objects via `gix::objs::{Tree, Commit}` + `repo.write_object(...)` and update the current branch ref (`HEAD` target or `refs/heads/main` on unborn repo).

- [x] **Step 4: Run tests and lints**

Run: `cargo test -p ng-vcs; cargo clippy -p ng-vcs --no-deps --all-targets -- -D warnings; cargo fmt --check`
Expected: PASS (0 warnings).

- [x] **Step 5: Commit**

```powershell
git add crates/ng-vcs/
git commit -m "feat(ng-vcs): add pure-Rust worktree status, bounded diff and commit builder"
```

---

### Task 2: `ng-mcp` Workspace Crate, 4-Tier Policy Engine & CMT-4 Encrypted Local Audit Log

**Files:**
- Modify: `Cargo.toml` (add `"crates/ng-mcp"` to `members` and `[workspace.dependencies]`)
- Create: `crates/ng-mcp/Cargo.toml`
- Create: `crates/ng-mcp/src/lib.rs`
- Create: `crates/ng-mcp/src/policy.rs`
- Create: `crates/ng-mcp/src/audit.rs`
- Create: `crates/ng-mcp/tests/policy_and_audit.rs`

**Interfaces:**
- Consumes: `seal_envelope`, `open_envelope`, `AadContext`, `ObjectType`, `DeviceIdentity`, `PROTOCOL_VERSION` (`ng-crypto`); `CoreError`, `SecretVault` (`ng-core`).
- Produces:
  - `pub enum McpError { AccessDenied(String), ApprovalDenied, InvalidPolicy(String), AuditIntegrityFailed(String), Protocol(String), RepoNotFound(String), Core(#[from] CoreError), Vcs(#[from] VcsError), Io(#[from] std::io::Error) }`
  - `pub enum AgentTier { Read, Draft, WriteGuarded }` *(Note: `Admin` is intentionally NOT representable as a grantable variant; deserializing `"admin"` returns `McpError::InvalidPolicy`!)*
  - `pub enum RequiredTier { Read, Draft, WriteGuarded, Admin }`
  - `pub struct RepoGrant { pub repo_id: Uuid, pub tier: AgentTier }`
  - `pub struct AgentPolicy { pub agent_id: String, pub grants: Vec<RepoGrant> }`
  - `pub struct McpPolicyStore` backed by `<state_dir>/mcp_policy.json` with `load(&self)`, `grant_repo(&self, agent_id: &str, repo_id: Uuid, tier: AgentTier)`, `revoke_repo(&self, agent_id: &str, repo_id: Uuid)`, `list_grants(&self, agent_id: Option<&str>)`, `authorize(&self, agent_id: &str, repo_id: Uuid, required: RequiredTier) -> Result<AgentTier, McpError>` (always rejects `RequiredTier::Admin` and unlisted repos!)
  - `pub enum AuditDecision { Allowed, Approved, DeniedByHuman, BlockedByPolicy, Failed }`
  - `pub struct AuditEntry { pub seq: u64, pub timestamp_unix: i64, pub agent_id: String, pub repo_id: Option<Uuid>, pub action: String, pub required_tier: String, pub decision: AuditDecision, pub detail: String }`
  - `pub struct EncryptedAuditLog` backed by `<state_dir>/mcp_audit.log` using a key derived from the local device signing/KEM secret via `BLAKE3` (`derive_audit_key(device: &DeviceIdentity) -> Zeroizing<[u8; 32]>`) and CMT-4 `seal_envelope` with `AadContext { protocol_version: PROTOCOL_VERSION, repo_id: Uuid::nil(), epoch: seq, object_type: ObjectType::SocialEvent }` (or dedicated `ObjectType` — wait: reuse `ObjectType::ColdBackup` or add `ObjectType::AuditLog = 6` in `ng-crypto`! Adding `ObjectType::AuditLog = 6` cleanly prevents cross-type replay with repo objects!). Methods: `append(&self, entry: AuditEntry) -> Result<(), McpError>` and `read_all(&self) -> Result<Vec<AuditEntry>, McpError>` (verifying monotonic `seq = 1..=N` and every CMT-4 envelope tag!).

- [x] **Step 1: Write failing tests covering Review Focus #1 (unlisted repo + `"admin"` config rejection) and Review Focus #5 (encrypted audit log zero-plaintext & bit-flip tamper detection)**

Create `crates/ng-mcp/tests/policy_and_audit.rs`:
```rust
#[test]
fn policy_denies_unlisted_repos_and_rejects_admin_escalation() {
    // 1. Grant agent "claude" Read on repo_a; deny repo_b -> Err(McpError::AccessDenied)
    // 2. Request RequiredTier::WriteGuarded on repo_a -> Err(McpError::AccessDenied)
    // 3. Request RequiredTier::Admin even with WriteGuarded grant -> Err(McpError::AccessDenied)
    // 4. Write raw JSON with `"tier": "admin"` to mcp_policy.json -> load() MUST return Err(McpError::InvalidPolicy)
}

#[test]
fn audit_log_encrypts_entries_and_detects_tampering() {
    // 1. Append entries containing "SuperGizliProje" and "knk auth guncelledim"
    // 2. Read raw bytes of mcp_audit.log -> assert neither string appears anywhere
    // 3. read_all() returns exact 2 entries in seq order 1, 2
    // 4. Flip 1 byte in mcp_audit.log -> read_all() MUST return Err(McpError::AuditIntegrityFailed)
}
```

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-mcp --test policy_and_audit`
Expected: FAIL.

- [x] **Step 3: Add `ObjectType::AuditLog = 6` in `ng-crypto/src/envelope.rs` (keeping all existing discriminants `1..=5` intact) and implement `crates/ng-mcp` (`policy.rs`, `audit.rs`, `lib.rs`)**

- `policy.rs`: Atomic JSON writes (`create_new` temp + rename), strict `deny_unknown_fields` + custom tier deserialization rejecting `"admin"` with a clear `InvalidPolicy` error.
- `audit.rs`: Length-prefixed binary stream of `postcard`-encoded `EncryptedEnvelope`s (`u32 LE len || envelope_bytes`), deriving the 32-byte audit key from `DeviceIdentity` secret bytes via `blake3::derive_key("netground-v1-local-audit-log", &secret_bytes)`, verifying sequential `epoch == seq` (`1..=N`) on `read_all()`.

- [x] **Step 4: Run tests and lints**

Run: `cargo test -p ng-crypto -p ng-mcp; cargo clippy -p ng-mcp --no-deps --all-targets -- -D warnings; cargo fmt --check`
Expected: PASS (0 warnings).

- [x] **Step 5: Commit**

```powershell
git add Cargo.toml Cargo.lock crates/ng-crypto/ crates/ng-mcp/
git commit -m "feat(ng-mcp): add 4-tier agent policy engine and CMT-4 encrypted audit log"
```

---

### Task 3: MCP Tool & Resource Router with Mandatory `HumanApprovalGate` (`ng-mcp`)

**Files:**
- Create: `crates/ng-mcp/src/router.rs`
- Modify: `crates/ng-mcp/src/lib.rs`
- Create: `crates/ng-mcp/tests/router_tools.rs`

**Interfaces:**
- Consumes: `NetgroundClient`, `HumanApprovalGate`, `ApprovalAction`, `RepoInfo` (`ng-core`); `inspect_repo_status`, `compute_repo_diff`, `create_worktree_commit` (`ng-vcs`); `McpPolicyStore`, `EncryptedAuditLog`, `AgentTier`, `RequiredTier`, `AuditDecision` (`policy.rs`, `audit.rs`).
- Produces:
  - `pub struct McpToolDescriptor { pub name: &'static str, pub description: &'static str, pub input_schema: serde_json::Value }`
  - `pub struct McpResourceDescriptor { pub uri: String, pub name: String, pub description: String, pub mime_type: &'static str }`
  - `pub struct McpRouter<T: SyncTransport>` with:
    - `pub fn list_tools(&self) -> Vec<McpToolDescriptor>` (all 10 V1 tools with strict JSON Schema)
    - `pub fn list_resources(&self, agent_id: &str) -> Result<Vec<McpResourceDescriptor>, McpError>` (filtered strictly to repos granted to `agent_id`!)
    - `pub fn list_resource_templates(&self) -> Vec<McpResourceTemplate>` (`netground://repo/{repo_id}/feed`, `netground://repo/{repo_id}/status`)
    - `pub async fn call_tool(&self, agent_id: &str, name: &str, args: serde_json::Value) -> Result<serde_json::Value, McpError>`
    - `pub async fn read_resource(&self, agent_id: &str, uri: &str) -> Result<serde_json::Value, McpError>`

- [x] **Step 1: Write failing tests covering Review Focus #1 (unlisted repo denial + audit) and Review Focus #2 (mandatory `HumanApprovalGate` on `WriteGuarded` even when `strict_human_presence == false`)**

Create `crates/ng-mcp/tests/router_tools.rs`:
```rust
#[tokio::test]
async fn router_enforces_repo_allowlist_and_mandatory_approval_even_when_strict_mode_is_off() {
    // 1. Setup repo_a (strict_human_presence = false) and repo_b; grant "codex" WriteGuarded ONLY on repo_a
    // 2. list_resources("codex") and netground_repo_list MUST return ONLY repo_a (never repo_b!)
    // 3. netground_repo_status / netground_repo_diff / netground_team_feed on repo_b -> Err(McpError::AccessDenied) + BlockedByPolicy audit entry
    // 4. With DenyAllGate: netground_commit_and_push, netground_send_ping, netground_backup_create on repo_a
    //    MUST return Err(McpError::ApprovalDenied) BEFORE committing/signing/calling transport + DeniedByHuman audit entry
    // 5. With AllowAllGate: netground_commit_and_push commits, pushes, sends ping, logs Approved audit entry;
    //    netground_team_feed returns the decrypted ping; netground_backup_create + netground_backup_list work end-to-end
}
```

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-mcp --test router_tools`
Expected: FAIL.

- [x] **Step 3: Implement `crates/ng-mcp/src/router.rs`**

- Enforce policy & audit on EVERY tool/resource call (using a small helper so no branch can bypass audit logging!).
- For `WriteGuarded` tools (`netground_commit_and_push`, `netground_send_ping`, `netground_backup_create`), invoke `self.approval_gate.request_approval(&action).await?` unconditionally BEFORE calling `create_worktree_commit`, `client.push`, `client.send_ping`, or `client.create_server_snapshot`! (To avoid double-prompting when `repo.policy.strict_human_presence == true` inside `NetgroundClient`, construct the MCP-internal `NetgroundClient` with `AllowAllGate` while `McpRouter` owns the authoritative `HumanApprovalGate` for all MCP calls, OR track per-call approval cleanly — document this clearly so human approval is requested exactly once per guarded MCP action and NEVER skipped!)
- Add `ApprovalAction::CreateBackup { repo_name: String, label: Option<String> }` (or reuse/extend `ApprovalAction` in `ng-core/src/approval.rs` cleanly — check exhaustive `match` in `ng-cli/src/tty_gate.rs` and update it too!).

- [x] **Step 4: Run tests and lints**

Run: `cargo test -p ng-mcp -p ng-core -p ng-cli; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --check`
Expected: PASS (0 warnings).

- [x] **Step 5: Commit**

```powershell
git add crates/ng-core/ crates/ng-cli/ crates/ng-mcp/
git commit -m "feat(ng-mcp): implement MCP tool and resource router with mandatory approval gate"
```

---

### Task 4: JSON-RPC 2.0 MCP Protocol, `stdio` Transport & Loopback-Only HTTP/SSE Transport (`ng-mcp`)

**Files:**
- Create: `crates/ng-mcp/src/protocol.rs`
- Create: `crates/ng-mcp/src/transport_stdio.rs`
- Create: `crates/ng-mcp/src/transport_http.rs`
- Modify: `crates/ng-mcp/src/lib.rs`
- Create: `crates/ng-mcp/tests/transports.rs`

**Interfaces:**
- Consumes: `McpRouter` (`router.rs`), `axum`, `tokio`, `serde_json`, `blake3`, `rand`.
- Produces:
  - `pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";`
  - `pub const MAX_JSONRPC_FRAME_BYTES: usize = 2 * 1024 * 1024;` (2 MiB)
  - `pub async fn handle_jsonrpc_message<T: SyncTransport>(router: &McpRouter<T>, agent_id: &str, raw_line: &str) -> Option<String>` (returns `None` for notifications like `notifications/initialized`, valid JSON-RPC 2.0 response/error for all requests including parse error `-32700`, invalid request `-32600`, method not found `-32601`, invalid params `-32602`, access/approval denied `-32001`/`-32002`)
  - `pub async fn serve_stdio<T, R, W>(router: Arc<McpRouter<T>>, agent_id: String, reader: R, writer: W) -> Result<(), McpError>` (injectable `AsyncBufRead` + `AsyncWrite` for deterministic tests; caps every line at `MAX_JSONRPC_FRAME_BYTES`; never writes logs to writer)
  - `pub struct HttpMcpConfig { pub bind_addr: SocketAddr, pub agent_id: String }`
  - `pub struct RunningHttpMcp { pub addr: SocketAddr, pub bearer_token: Zeroizing<String>, pub router: axum::Router }`
  - `pub fn build_http_mcp_router<T: SyncTransport + 'static>(router: Arc<McpRouter<T>>, config: HttpMcpConfig) -> Result<(axum::Router, Zeroizing<String>), McpError>` (MUST reject `!config.bind_addr.ip().is_loopback()` immediately!; validates `Host` is loopback, rejects any non-loopback `Origin` header with `403`, verifies `Authorization: Bearer <token>` in constant time via `blake3::Hash::eq` with `401`, exposes `POST /mcp` JSON-RPC endpoint and `GET /mcp/sse` keepalive/event stream capped at `MAX_JSONRPC_FRAME_BYTES`)

- [x] **Step 1: Write failing tests covering Review Focus #3 (non-loopback bind rejection, missing/wrong bearer `401`, cross-origin DNS rebinding `403`) and Review Focus #4 (malformed JSON, oversized `> 2 MiB` frame, unknown method over `stdio` without crashing loop)**

Create `crates/ng-mcp/tests/transports.rs`:
```rust
#[tokio::test]
async fn stdio_handles_mcp_lifecycle_malformed_and_oversized_frames_cleanly() {
    // Feed initialize -> notifications/initialized -> tools/list -> malformed JSON -> >2 MiB line -> unknown method -> ping
    // Verify valid JSON-RPC responses for each request, None for notification, server keeps responding on final ping!
}

#[tokio::test]
async fn http_mcp_rejects_non_loopback_bind_bad_token_and_cross_origin_rebinding() {
    // 1. bind_addr 0.0.0.0:0 -> Err(McpError::Protocol)
    // 2. bind_addr 127.0.0.1:0 -> Ok, start server
    // 3. POST /mcp without Bearer -> 401; with wrong Bearer -> 401
    // 4. POST /mcp with valid Bearer + Origin: https://evil.example -> 403
    // 5. POST /mcp with valid Bearer + Host: evil.example -> 403
    // 6. POST /mcp with valid Bearer + loopback Host -> 200 JSON-RPC initialize & tools/list response!
}
```

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-mcp --test transports`
Expected: FAIL.

- [x] **Step 3: Implement `protocol.rs`, `transport_stdio.rs`, and `transport_http.rs`**

- `protocol.rs`: Support MCP methods `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, `resources/list`, `resources/templates/list`, `resources/read` returning spec-compliant MCP envelopes (`content: [{ type: "text", text: ... }]`, `isError` on tool-level access/approval denials or structured JSON-RPC error).
- `transport_stdio.rs`: Bounded line reader (`take(MAX_JSONRPC_FRAME_BYTES + 1)` draining to `\n` if oversized so one huge line yields a clean `-32600` error and does NOT OOM or desync subsequent lines!).
- `transport_http.rs`: Generate 32-byte CSPRNG hex bearer token (`Zeroizing`), compare BLAKE3 hashes in constant time (`blake3::Hash::eq`), reject non-loopback `bind_addr`, non-loopback `Host`, and any non-loopback `Origin` (`http://127.0.0.1...`, `http://localhost...`, `http://[::1]...` allowed; anything else `403`), and set Axum `DefaultBodyLimit::max(MAX_JSONRPC_FRAME_BYTES)`.

- [x] **Step 4: Run tests and lints**

Run: `cargo test -p ng-mcp; cargo clippy -p ng-mcp --no-deps --all-targets -- -D warnings; cargo fmt --check`
Expected: PASS (0 warnings).

- [x] **Step 5: Commit**

```powershell
git add crates/ng-mcp/
git commit -m "feat(ng-mcp): add JSON-RPC 2.0 MCP protocol, stdio and loopback-only HTTP transports"
```

---

### Task 5: Auto-Config Generator for Claude, Codex, Antigravity & Generic Clients (`ng-mcp`)

**Files:**
- Create: `crates/ng-mcp/src/client_config.rs`
- Modify: `crates/ng-mcp/src/lib.rs`

**Interfaces:**
- Consumes: `serde_json`.
- Produces:
  - `pub enum McpClientKind { Claude, Codex, Antigravity, Generic }`
  - `pub struct GeneratedClientConfig { pub client: McpClientKind, pub format: &'static str, pub suggested_path_hint: String, pub snippet: String }`
  - `pub fn generate_client_config(client: McpClientKind, ng_binary_path: &Path, data_dir: Option<&Path>) -> GeneratedClientConfig`
  - `pub fn merge_json_mcp_config(existing_json: Option<&str>, server_name: &str, ng_binary_path: &Path, agent_id: &str, data_dir: Option<&Path>) -> Result<String, McpError>` (safely preserves all existing `mcpServers` entries in a user's Claude/Antigravity JSON config without overwriting other MCP servers!)

- [x] **Step 1: Write failing unit tests in `crates/ng-mcp/src/client_config.rs`**

```rust
#[test]
fn generates_valid_configs_for_claude_codex_antigravity_and_preserves_existing_servers() {
    // 1. Verify Claude & Antigravity snippets parse as valid JSON containing mcpServers.netground.command & args ["mcp", "serve", "--transport", "stdio", "--agent", ...]
    // 2. Verify Codex snippet produces valid TOML `[mcp_servers.netground]` block with command & args
    // 3. Verify merge_json_mcp_config preserves an existing `"other-server"` entry intact while inserting `"netground"`
    // 4. Verify zero secret/key/passphrase/token fields appear in any generated snippet
}
```

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-mcp client_config`
Expected: FAIL.

- [x] **Step 3: Implement `crates/ng-mcp/src/client_config.rs`**

Generate clean JSON for `Claude` (`mcpServers.netground`), `Antigravity` (`mcpServers.netground`), `Generic`, and TOML for `Codex` (`[mcp_servers.netground]`). Properly escape Windows backslashes in both JSON and TOML paths!

- [x] **Step 4: Run tests and lints**

Run: `cargo test -p ng-mcp; cargo clippy -p ng-mcp --no-deps --all-targets -- -D warnings; cargo fmt --check`
Expected: PASS (0 warnings).

- [x] **Step 5: Commit**

```powershell
git add crates/ng-mcp/
git commit -m "feat(ng-mcp): add Claude, Codex, Antigravity and generic MCP config generators"
```

---

### Task 6: `ng mcp` CLI Subcommands & Live End-to-End Agent Integration Suite (`ng-cli`)

**Files:**
- Modify: `crates/ng-cli/Cargo.toml` (add `ng-mcp = { workspace = true }`)
- Modify: `crates/ng-cli/src/commands.rs`
- Create: `crates/ng-cli/tests/e2e_mcp_agents.rs`

**Interfaces:**
- Consumes: `McpPolicyStore`, `EncryptedAuditLog`, `McpRouter`, `serve_stdio`, `build_http_mcp_router`, `generate_client_config`, `merge_json_mcp_config`, `AgentTier`, `McpClientKind` (`ng-mcp`); `NetgroundClient`, `HttpWsTransport`, `build_router` (`ng-server` in dev-deps).
- Produces: New `ng mcp` subcommands:
  - `ng mcp serve [--transport stdio|http] [--port <u16>] [--agent <name>]` (note: in `http` mode binds strictly `127.0.0.1:<port>` and prints the one-time session bearer token + URL to `stderr` only, never `stdout`!)
  - `ng mcp config --client claude|codex|antigravity|generic [--out <path>]` (prints snippet by default; only writes to `--out` when explicitly supplied, merging safely if JSON exists)
  - `ng mcp policy grant --agent <name> --repo <repo-id-or-path> --tier read|draft|write-guarded`
  - `ng mcp policy revoke --agent <name> --repo <repo-id-or-path>`
  - `ng mcp policy list [--agent <name>]`
  - `ng mcp audit [--limit <usize>]` (decrypts and prints sanitized audit records)

- [x] **Step 1: Write failing E2E test in `crates/ng-cli/tests/e2e_mcp_agents.rs` covering Review Focus #2 & #5 against a live `ng-server`**

```rust
#[tokio::test]
async fn mcp_agent_reads_diff_and_feed_and_pushes_only_with_human_approval_while_server_and_audit_stay_encrypted() {
    // 1. Launch live ng-server (temp SQLite + blobs), Alice & Bob initialize identities, Alice creates repo "AjanProjesi" (strict_human_presence = false) and invites Bob
    // 2. Alice commits `app.rs` and pushes with ping "knk api katmanini aciyorum"
    // 3. Alice runs `ng mcp policy grant --agent claude --repo <id> --tier write-guarded`
    // 4. Drive real JSON-RPC MCP session over `serve_stdio` (and verify a loopback HTTP `/mcp` call too):
    //    - `initialize` -> `tools/list` (10 tools present)
    //    - `netground_repo_diff` & `netground_team_feed` -> Claude sees decrypted diff and "knk api katmanini aciyorum"
    //    - Edit `app.rs`, call `netground_commit_and_push` with DenyAllGate -> rejected (ApprovalDenied), server seq unchanged!
    //    - Call `netground_commit_and_push` with AllowAllGate + ping "knk claude ile testi ekledim" -> succeeds!
    // 5. Bob runs `ng pull` & `ng feed` -> receives Claude's human-approved PQC-signed commit and ping!
    // 6. Verify `ng mcp audit` prints sanitized Allowed/DeniedByHuman/Approved entries AND raw `mcp_audit.log` bytes on disk contain ZERO plaintext ("AjanProjesi", "knk claude ile testi ekledim")
    // 7. Verify `ng-server` SQLite + blobs contain ZERO plaintext!
    // 8. Verify `ng mcp config --client claude|codex|antigravity` outputs clean valid configs!
}
```

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-cli --test e2e_mcp_agents`
Expected: FAIL.

- [x] **Step 3: Implement `ng mcp` subcommands in `crates/ng-cli/src/commands.rs`**

Wire all `McpCommand` variants cleanly to `ng-mcp`, passing all untrusted fields printed by `ng mcp policy list` and `ng mcp audit` through `sanitize_terminal_text`!

- [x] **Step 4: Run full workspace verification suite**

Run: `cargo fmt --check; cargo clippy --workspace --all-targets -- -D warnings; cargo test --workspace`
Expected: PASS (0 warnings, all 8 workspace crates green).

- [x] **Step 5: Commit**

```powershell
git add crates/ng-cli/
git commit -m "feat(ng-cli): add ng mcp serve/config/policy/audit and live E2E agent suite"
```
