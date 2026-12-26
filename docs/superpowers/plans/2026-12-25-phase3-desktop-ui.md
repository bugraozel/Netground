# Netground Phase 3 (Dedicated Desktop Software UI — `apps/ng-desktop`) Implementation Plan

> Tamamlandı. Kutular, main dalındaki teslim edilen kapsamı geriye dönük gösterir. Geçmişteki test çalıştırma sırasının kaydı değildir.

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build Netground's dedicated native desktop application (`apps/ng-desktop`) using Tauri 2 with zero Node.js dependencies, implementing the 4-zone Discord + GitHub hybrid dark-mode Zero-Trust UI, Chat↔Code bridge, Command Palette (`Ctrl+K`), live MCP `stdio` approval modal via local IPC, and transparent local/BYOK AI Review & Drafting drawer.

**Architecture:** Extends `ng-vcs` with pure-Rust file browsing and commit history APIs, adds a loopback bearer-authenticated `DesktopApprovalBridge` IPC layer in `ng-mcp` (wiring live desktop modals into `ng mcp serve --transport stdio`), and adds `apps/ng-desktop` to the Cargo workspace. All cryptographic operations, `ng-core`/`ng-mcp` orchestration, WebSocket repo signals, and optional Ollama/BYOK HTTP calls execute strictly in-process inside Rust (`DesktopBackend` + `AiAssistant`), while the WebView renders bundled static assets under an offline CSP (`connect-src 'none'`) with zero `node_modules` supply-chain surface.

**Tech Stack:** Rust (2021 edition), `tauri = "2.13"` + `tauri-build = "2.8"` (`frontendDist: "../ui"`, `withGlobalTauri: true`, Edge WebView2 on Windows), existing workspace crates (`ng-crypto`, `ng-vcs`, `ng-social`, `ng-sync`, `ng-core`, `ng-mcp`, `ng-cli`), pure bundled ES2022 + CSS Custom Properties + inline Lucide-style SVG icons.

**Spec:** [docs/superpowers/specs/2026-12-24-netground-design.md](../../specs/2026-12-24-netground-design.md) (§7.4, §8, §9 Phase 3)

## Global Constraints

- Pure-Rust build with ZERO Node.js / `npm` / `node_modules` dependencies (`cargo build -p ng-desktop`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo fmt --check`, `cargo test --workspace` all green).
- Strict offline WebView CSP in `tauri.conf.json`: `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self' data:; connect-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`. No remote scripts, no remote CDN fonts, no direct WebView network calls.
- XSS-proof DOM rendering: NEVER assign untrusted repo names, file contents, commit messages, diffs, channel names, or `"knk güncelledim"` chat text to `innerHTML` — use `textContent` and explicit DOM element construction everywhere.
- Exact 4-zone Discord + GitHub dark-mode layout:
  - Zone 1 (Workspace/Team Rail): workspace icons + bottom `Ctrl+K`, Security/Key Center, AI & MCP Hub, Settings.
  - Zone 2 (Left Sidebar): accordion **Repolar** (`Kod / Dosyalar`, `Commit Geçmişi`, `Diff / Değişiklikler`, `Repo Sohbeti`, `Yedekleme Kasası`) + encrypted **Ekip Kanalları (`#`)** + bottom user profile, sync status, and active **PQC (`ML-KEM-768 + ML-DSA-65`) / Epoch** pill.
  - Zone 3 (Main Workspace): switches cleanly between **Code Mode (GitHub)** and **Chat & Feed Mode (Discord)** with inline `#a1b2c3` commit preview cards, split-view diff drawer, line-click-to-thread bridge, sync progress bar, and clickable `"Doğrulandı (Ed25519 + ML-DSA-65)"` Zero-Trust verification popovers.
  - Zone 4 (Collapsible Right Context Inspector): Members/Roles/Safety-Numbers in Chat mode; Cryptographic Proof summary (PQC signature, CMT-4 `key_commitment`, epoch, `state_root_fingerprint`, timestamp, line delta) in Code mode.
- Exact aesthetic palette & typography: dark surfaces `#090B0E` (rail), `#0E1014` (canvas), `#12151C` (sidebar), `#161920` (elevated surfaces/inspector), crisp 1px borders (`#262C3A`), clean inline SVG icons (no emojis as UI chrome), sans-serif UI (`Inter`/`Geist`/system UI) + monospace code/hashes/epochs (`JetBrains Mono`/`Geist Mono`/system mono), visible `:focus-visible` rings, `prefers-reduced-motion` respected.
- Zero-Knowledge server boundary preserved: `#genel`/`#duyurular`/`#sistem-olaylari` channels ride inside encrypted `ng-social` `ChatNote` / `CommitPing` payloads so `ng-server` never learns channel names or messages.
- Live MCP approval IPC (`DesktopApprovalBridge`): binds strictly to `127.0.0.1:0`, authenticates via a 256-bit CSPRNG bearer token stored in `<state_dir>/desktop_approval.json` (`0o600` on Unix), validates loopback `Host`/`Origin`, and `DesktopIpcApprovalGate` fails closed (`Ok(false)`) whenever `ng-desktop` is unavailable or times out.
- AI Review & Drafting Drawer (§7.4): read-only & drafting ONLY (never mutates files or keys), requires explicit user-selected files + pre-send `AiContextPreview`, runs HTTP calls strictly in Rust (`reqwest`), and blocks `.git`/`.netground`/symlinks/`..`.

## Review Focus

1. **XSS / DOM injection & strict WebView CSP:** A peer commits code or sends a `"knk güncelledim"` ping containing `<img src=x onerror=alert(1)>` or `<script>...</script>`; UI rendering must escape/isolate via `textContent` and `tauri.conf.json` CSP must block inline scripts and all network egress (`connect-src 'none'`). *(Tested in Tasks 5, 6 & 7)*
2. **MCP `stdio` live approval IPC hijacking & fail-closed behavior:** A local caller missing the bearer token or sending a cross-origin `Origin` to `DesktopApprovalBridge` must receive `401`/`403`; when `ng-desktop` is closed or removes its lockfile, `DesktopIpcApprovalGate` must fail closed (`Ok(false)`), never auto-approving. *(Tested in Task 2)*
3. **Zero-Trust cryptographic proof honesty:** `"Doğrulandı (Ed25519 + ML-DSA-65)"` and `key_commitment` fields in `DesktopBackend::get_crypto_proof` must derive directly from live `ng-core`/`ng-crypto` verification (uncommitted local edits must report `verified: false` / `"Yerel Değişiklik — İmzalanmadı"`, never hardcoded verified). *(Tested in Tasks 3 & 6)*
4. **AI Drawer exfiltration & path boundary guard:** `AiAssistant::build_context_preview` and `send_prompt` must reject `.git/`, `.netground/`, `..`, symlinks, and oversized total context (`> 256 KiB`) before making any outbound HTTP request. *(Tested in Task 4)*
5. **`ng-vcs::browse` path traversal, binary OOM & ambiguous `#hash` lookup:** `read_file_content` must reject `../`, `.git/config`, `.netground/repo.bin`, and bound binary/large files (`<= 2 MiB`); `resolve_short_commit_hash` must return clean errors/empty matches on unknown or ambiguous short prefixes without panicking. *(Tested in Task 1)*

---

## File Structure

```text
Netground/
├── Cargo.toml                                      # Add "apps/ng-desktop" workspace member & tauri deps
├── crates/
│   ├── ng-vcs/
│   │   ├── src/
│   │   │   ├── lib.rs                              # Export browse module APIs
│   │   │   └── browse.rs                           # Pure-Rust tree list, bounded file reader, commit log & short-hash resolver
│   │   └── tests/
│   │       └── browse_ops.rs                       # Review Focus #5 tests
│   ├── ng-mcp/
│   │   ├── src/
│   │   │   ├── lib.rs                              # Export approval_ipc
│   │   │   └── approval_ipc.rs                     # Loopback bearer-auth DesktopApprovalBridge & fail-closed DesktopIpcApprovalGate
│   │   └── tests/
│   │       └── approval_ipc.rs                     # Review Focus #2 tests
│   └── ng-cli/
│       └── src/
│           └── main.rs                             # Wire DesktopIpcApprovalGate (fail-closed fallback) into `ng mcp serve --transport stdio`
└── apps/
    └── ng-desktop/
        ├── Cargo.toml                              # Tauri 2 binary + library crate (`ng_desktop`)
        ├── build.rs                                # `tauri_build::build()`
        ├── tauri.conf.json                         # Zero-Node `frontendDist: "../ui"`, strict offline CSP, dark window defaults
        ├── capabilities/
        │   └── default.json                        # Minimal Tauri 2 capability set (core:default only)
        ├── icons/
        │   └── icon.png                            # Clean minimal Netground app icon (generated PNG/ICO for tauri-build)
        ├── src/
        │   ├── lib.rs                              # Public exports for testable backend & AI assistant
        │   ├── backend.rs                          # DesktopBackend: workspaces, channels, code/chat views, crypto proofs, backup/MCP hub
        │   ├── ai_assistant.rs                     # Read/Review/Draft AI client (Ollama / LM Studio / BYOK) with AiContextPreview
        │   ├── tauri_commands.rs                   # Thin `#[tauri::command]` adapters delegating to DesktopBackend & AiAssistant
        │   └── main.rs                             # Tauri 2 app bootstrap, live WS signal emitter & DesktopApprovalBridge host
        ├── tests/
        │   ├── desktop_backend.rs                  # Review Focus #3 + live backend + MCP approval bridge E2E tests
        │   └── ai_assistant.rs                     # Review Focus #4 loopback mock Ollama/OpenAI tests
        └── ui/
            ├── index.html                          # 4-zone shell markup (zero inline scripts)
            ├── styles/
            │   ├── tokens.css                      # Exact #0E1014/#161920 palette, typography, spacing, focus & reduced-motion rules
            │   ├── layout.css                      # 4-zone grid, responsive collapse, split-view diff pane
            │   └── components.css                  # Accordion, chat bubbles, #hash cards, badges, popovers, Ctrl+K palette, modals
            └── src/
                ├── main.js                         # App bootstrap, keyboard shortcuts (Ctrl+K), Tauri event listeners
                ├── bridge.js                       # Thin `window.__TAURI__.core.invoke` wrapper + demo/preview fallback check
                ├── state.js                        # Reactive client-side UI store
                ├── icons.js                        # Crisp inline Lucide-style SVG icon factories (zero emojis)
                ├── syntax.js                       # Lightweight pure-JS tokenizer for safe DOM syntax highlighting (textContent only)
                ├── command_palette.js              # Ctrl+K / Cmd+K fuzzy switcher across repos, files, commits, channels
                ├── security_popover.js             # Zero-Trust "Doğrulandı (Ed25519 + ML-DSA-65)" verification badge & popover
                ├── approval_modal.js               # Live MCP WriteGuarded Approve / Deny modal
                └── views/
                    ├── sidebar.js                  # Workspace Rail + Accordion Repos + # Channels + PQC/Epoch footer
                    ├── code_view.js                # GitHub Code Explorer, line-click-to-thread bridge, Diff & Commit History
                    ├── chat_view.js                # Discord E2EE Chat/Feed, inline #a1b2c3 commit cards -> Split-View Diff
                    ├── inspector.js                # Collapsible Right Context Panel (Members vs Cryptographic Proof)
                    ├── vault_security_view.js      # Backup Vault (.ngbak & snapshots) + Security/Key Center (Recovery Kit & Safety Numbers)
                    └── mcp_ai_view.js              # Claude/Codex/Antigravity MCP Hub, Audit Viewer & Review/Draft AI Drawer
```

---

## Tasks

### Task 1: Pure-Rust File Tree, Bounded File Reader & Commit History Browser (`ng-vcs`)

**Files:**
- Create: `crates/ng-vcs/src/browse.rs`
- Modify: `crates/ng-vcs/src/lib.rs`
- Create: `crates/ng-vcs/tests/browse_ops.rs`

**Interfaces:**
- Consumes: `gix`, `validate_entry_name`, `ensure_no_symlink_components`, `is_internal_repo_entry`, `MAX_TREE_DEPTH`, `VcsError` (`crates/ng-vcs/src/git_bridge.rs`, `worktree.rs`).
- Produces:
  - `pub const MAX_PREVIEW_FILE_BYTES: usize = 2 * 1024 * 1024;` (2 MiB cap for UI code viewing)
  - `pub struct TreeFileEntry { pub path: String, pub size_bytes: u64, pub is_executable: bool }`
  - `pub struct FileContentView { pub path: String, pub content: Option<String>, pub is_binary: bool, pub truncated: bool, pub size_bytes: u64, pub line_count: usize }`
  - `pub struct CommitSummary { pub oid: String, pub short_oid: String, pub author_name: String, pub author_email: String, pub timestamp_unix: i64, pub message_summary: String, pub message_body: String, pub parents: Vec<String> }`
  - `pub enum ShortHashResolution { Unique(CommitSummary), Ambiguous(Vec<String>), NotFound }`
  - `pub fn list_tree_files(repo_path: &Path, rev: Option<&str>) -> Result<Vec<TreeFileEntry>, VcsError>` (when `rev == None`, lists validated worktree files excluding `.git`/`.netground`/symlinks; when `Some(r)`, lists blobs in commit `r`'s tree)
  - `pub fn read_file_content(repo_path: &Path, rel_path: &str, rev: Option<&str>) -> Result<FileContentView, VcsError>` (strictly validates `rel_path` against `..`, `.git`, `.netground`, Windows aliases, symlinks; returns `is_binary: true, content: None` on NUL/non-UTF-8; truncates cleanly at `MAX_PREVIEW_FILE_BYTES` on UTF-8 char boundary)
  - `pub fn list_commit_history(repo_path: &Path, rev: Option<&str>, limit: usize) -> Result<Vec<CommitSummary>, VcsError>` (walks parent chain cleanly in reverse-chronological order capped at `limit <= 500`)
  - `pub fn resolve_short_commit_hash(repo_path: &Path, prefix: &str) -> Result<ShortHashResolution, VcsError>` (validates hex `4..=40` chars, walks reachable commits from local/remote refs without panicking)

- [x] **Step 1: Write failing tests in `crates/ng-vcs/tests/browse_ops.rs` covering Review Focus #5**

Test listing tree files, reading text & binary files, rejecting `../`, `.git/config`, `.netground/repo.bin`, symlink paths, walking multi-commit history, and resolving `#a1b2c3` unique / unknown / invalid short hashes.

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-vcs --test browse_ops`
Expected: FAIL.

- [x] **Step 3: Implement `crates/ng-vcs/src/browse.rs` and export from `lib.rs`**

Reuse `git_bridge` and `worktree` path/rev validators strictly; never shell out to `git`.

- [x] **Step 4: Run tests and lints**

Run: `cargo test -p ng-vcs; cargo clippy -p ng-vcs --no-deps --all-targets -- -D warnings; cargo fmt --check`
Expected: PASS (0 warnings).

- [x] **Step 5: Commit**

```powershell
git add crates/ng-vcs/
git commit -m "feat(ng-vcs): add pure-Rust file tree, bounded file reader and commit history browser"
```

---

### Task 2: Loopback Live Desktop Approval IPC Bridge (`ng-mcp`) & `ng-cli` `stdio` Wiring

**Files:**
- Create: `crates/ng-mcp/src/approval_ipc.rs`
- Modify: `crates/ng-mcp/src/lib.rs`
- Create: `crates/ng-mcp/tests/approval_ipc.rs`
- Modify: `crates/ng-cli/src/main.rs`

**Interfaces:**
- Consumes: `ApprovalAction`, `HumanApprovalGate`, `CoreError` (`ng-core`), `axum`, `reqwest`, `blake3`, `rand`, `zeroize`, `tokio`.
- Produces:
  - `pub struct PendingApprovalRequest { pub request_id: Uuid, pub agent_id: String, pub action: ApprovalAction, pub created_at_unix: i64 }`
  - `pub struct DesktopApprovalBridge` — runs on `127.0.0.1:0`, writes `{ "addr": "127.0.0.1:<port>", "token": "<hex>", "pid": <pid> }` atomically (`0o600` on Unix) to `<state_dir>/desktop_approval.json` (and deletes it on drop/shutdown!), exposes `next_pending() / list_pending()` and `respond(request_id: Uuid, approved: bool) -> Result<(), McpError>` so `ng-desktop` pops a live modal and resolves the awaiting MCP caller!
  - `pub struct DesktopIpcApprovalGate` implementing `ng_core::HumanApprovalGate` — reads `<state_dir>/desktop_approval.json`, posts the approval request with `Authorization: Bearer <token>` over loopback HTTP with bounded timeout (e.g. 120s), and **ALWAYS fails closed (`Ok(false)`)** if the file is missing, `ng-desktop` is closed, the token is rejected, or the request times out!
  - Wire `DesktopIpcApprovalGate` in `crates/ng-cli/src/main.rs` for `ng mcp serve --transport stdio` (replacing static `DenyAllGate` while preserving identical fail-closed behavior whenever `ng-desktop` is not running!).

- [x] **Step 1: Write failing tests in `crates/ng-mcp/tests/approval_ipc.rs` covering Review Focus #2**

Test: (a) missing `desktop_approval.json` -> `DesktopIpcApprovalGate` returns `Ok(false)` (fail-closed); (b) wrong bearer token -> `401`, cross-origin `Origin: https://evil.example` -> `403`, non-loopback `Host` -> `403`; (c) valid bridge + `DesktopIpcApprovalGate`: caller awaits while desktop inspects `list_pending()` and responds `true` -> `Ok(true)`, responds `false` -> `Ok(false)`; (d) dropping bridge deletes `desktop_approval.json` and subsequent calls fail closed (`Ok(false)`).

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-mcp --test approval_ipc`
Expected: FAIL.

- [x] **Step 3: Implement `crates/ng-mcp/src/approval_ipc.rs`, export from `ng-mcp/src/lib.rs`, and wire `DesktopIpcApprovalGate` into `ng-cli/src/main.rs`**

Reuse `transport_http`'s loopback `Host`/`Origin` and constant-time BLAKE3 bearer verification helpers (`pub(crate)`) with zero duplication!

- [x] **Step 4: Run tests and lints**

Run: `cargo test -p ng-mcp -p ng-cli; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --check`
Expected: PASS (0 warnings).

- [x] **Step 5: Commit**

```powershell
git add crates/ng-mcp/ crates/ng-cli/
git commit -m "feat(ng-mcp): add loopback DesktopApprovalBridge IPC and wire fail-closed stdio gate"
```

---

### Task 3: Tauri 2 App Skeleton & Testable Pure-Rust `DesktopBackend` (`apps/ng-desktop`)

**Files:**
- Modify: `Cargo.toml` (add `"apps/ng-desktop"` workspace member and `tauri`, `tauri-build`)
- Create: `apps/ng-desktop/Cargo.toml`, `apps/ng-desktop/build.rs`, `apps/ng-desktop/tauri.conf.json`, `apps/ng-desktop/capabilities/default.json`, `apps/ng-desktop/icons/icon.png`, `apps/ng-desktop/icons/icon.ico`
- Create: `apps/ng-desktop/src/lib.rs`, `apps/ng-desktop/src/backend.rs`
- Create: `apps/ng-desktop/ui/index.html` (minimal valid placeholder so `tauri-build` compiles cleanly in Task 3 before Task 5 builds the full UI)
- Create: `apps/ng-desktop/tests/desktop_backend.rs`

**Interfaces:**
- Consumes: `NetgroundClient`, `SecretVault`, `OsKeyringVault`, `MemoryVault`, `LocalStore`, `RepoInfo`, `ApprovalAction`, `restore_cold_backup` (`ng-core`); `list_tree_files`, `read_file_content`, `list_commit_history`, `compute_repo_diff`, `inspect_repo_status`, `create_worktree_commit`, `resolve_short_commit_hash` (`ng-vcs`); `McpPolicyStore`, `EncryptedAuditLog`, `generate_client_config`, `DesktopApprovalBridge` (`ng-mcp`); `HttpWsTransport` (`ng-sync`).
- Produces:
  - `pub struct WorkspaceOverview { pub workspaces: Vec<WorkspaceItem>, pub identity: Option<IdentityOverview>, pub server_url: Option<String>, pub pending_approvals: usize }`
  - `pub struct CryptoProofView { pub verified: bool, pub status_label: String, pub signature_scheme: String, pub key_commitment_verified: bool, pub epoch: u64, pub manifest_seq: u64, pub state_root_fingerprint: Option<String>, pub author_pubkey_hash: Option<String>, pub commit_oid: Option<String>, pub timestamp_unix: Option<i64>, pub changed_lines_added: usize, pub changed_lines_removed: usize }`
  - `pub struct ChannelMessageView { pub seq: u64, pub epoch: u64, pub channel: String, pub kind: String, pub author_hint: String, pub author_pubkey_hash: String, pub created_at_unix: i64, pub message: String, pub commit_oid: Option<String>, pub file_path: Option<String>, pub line_range: Option<(u32, u32)>, pub review_status: Option<String>, pub verified: bool, pub event_hash_short: String, pub inline_commit_refs: Vec<CommitSummary> }` (parses `#a1b2c3` tokens in decrypted messages and resolves them via `resolve_short_commit_hash` for inline commit cards!)
  - `pub struct MemberVerificationView { pub user_pubkey_hash: String, pub role: String, pub device_count: usize, pub safety_number: String, pub is_self: bool }`
  - `pub struct DesktopBackend` providing clean async methods for EVERY UI panel:
    - Workspace & Identity (`get_overview`, `init_identity`, `export_invite_bundle`, `export_recovery_kit`)
    - Code Mode (`list_repo_files`, `read_repo_file`, `get_repo_status`, `get_repo_diff`, `get_commit_history`, `get_crypto_proof`, `commit_and_push`, `fetch_repo`, `pull_repo`)
    - Chat & Channels Mode (`list_channels`, `read_channel_messages`, `send_channel_message` [encodes `#channel` prefix inside encrypted `ChatNote` so server stays zero-knowledge!], `send_commit_ping`, `send_review_comment`, `list_repo_members`)
    - Command Palette (`search_palette(query)` returning matching repos, files, commits, channels!)
    - Backup Vault (`list_snapshots`, `create_snapshot`, `export_cold_backup`, `restore_cold_backup`)
    - Security & MCP Hub (`update_repo_policy`, `invite_member`, `revoke_member`, `get_mcp_config`, `list_mcp_grants`, `set_mcp_grant`, `revoke_mcp_grant`, `read_mcp_audit`)

- [x] **Step 1: Write failing tests in `apps/ng-desktop/tests/desktop_backend.rs` covering Review Focus #3 (honest `get_crypto_proof` — verified on signed manifest/commit, `verified: false` on uncommitted worktree edits) + `#a1b2c3` inline commit card resolution + encrypted `#genel` channel messaging + Command Palette search against live `ng-server`**

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-desktop --test desktop_backend`
Expected: FAIL.

- [x] **Step 3: Scaffold `apps/ng-desktop` (Cargo.toml, build.rs, tauri.conf.json with strict offline CSP, valid PNG/ICO icons, minimal placeholder `ui/index.html`) and implement `src/backend.rs` and `src/lib.rs`**

Ensure `DesktopBackend` uses `MemoryVault` cleanly in tests and `OsKeyringVault` in production, and derives `CryptoProofView.verified` strictly from verified `ng-core` manifest/epoch state (returning `verified: false, status_label: "Yerel Değişiklik — İmzalanmadı"` for uncommitted worktree diffs!).

- [x] **Step 4: Run tests and lints**

Run: `cargo test -p ng-desktop; cargo clippy --workspace --all-targets -- -D warnings; cargo fmt --check`
Expected: PASS (0 warnings).

- [x] **Step 5: Commit**

```powershell
git add Cargo.toml Cargo.lock apps/ng-desktop/
git commit -m "feat(ng-desktop): scaffold Tauri 2 app and implement DesktopBackend service layer"
```

---

### Task 4: Read-Only Review & Drafting AI Client (`apps/ng-desktop/src/ai_assistant.rs`)

**Files:**
- Create: `apps/ng-desktop/src/ai_assistant.rs`
- Modify: `apps/ng-desktop/src/lib.rs`
- Create: `apps/ng-desktop/tests/ai_assistant.rs`

**Interfaces:**
- Consumes: `read_file_content`, `compute_repo_diff` (`ng-vcs`), `reqwest` (`rustls-tls`), `serde`, `zeroize`.
- Produces:
  - `pub const MAX_AI_CONTEXT_BYTES: usize = 256 * 1024;` (256 KiB hard context cap)
  - `pub enum AiProviderKind { Ollama, OpenAiCompatible }`
  - `pub struct AiEndpointConfig { pub provider: AiProviderKind, pub base_url: String, pub model: String, pub api_key: Option<Zeroizing<String>> }` *(API key redacted in Debug, never written to repo files!)*
  - `pub struct AiContextPreview { pub repo_name: String, pub files: Vec<AiContextFileSummary>, pub include_diff: bool, pub diff_bytes: usize, pub total_bytes: usize }`
  - `pub enum AiTaskMode { AskQuestion, CodeReview, DraftCommitAndPing }`
  - `pub struct AiAssistant` with:
    - `pub fn build_context_preview(repo_path: &Path, repo_name: &str, selected_paths: &[String], include_diff: bool) -> Result<AiContextPreview, DesktopError>` (validates EVERY path via `ng-vcs` — rejects `.git/`, `.netground/`, `..`, symlinks, and enforces `<= MAX_AI_CONTEXT_BYTES`!)
    - `pub async fn run_assistant(config: &AiEndpointConfig, repo_path: &Path, repo_name: &str, selected_paths: &[String], include_diff: bool, mode: AiTaskMode, prompt: &str) -> Result<AiResponse, DesktopError>` (read-only & drafting ONLY; supports Ollama `/api/chat` and OpenAI-compatible `/v1/chat/completions` with bounded response cap & timeout!)

- [x] **Step 1: Write failing tests in `apps/ng-desktop/tests/ai_assistant.rs` covering Review Focus #4**

Test: (a) `build_context_preview` rejects `.git/config`, `.netground/repo.bin`, `../secret.txt`, and `> 256 KiB` total context BEFORE any HTTP call; (b) loopback mock Ollama `/api/chat` returns a review response and receives ONLY the exact user-selected files; (c) loopback mock OpenAI-compatible `/v1/chat/completions` attaches `Authorization: Bearer <byok>` and returns a `"knk güncelledim"` draft without modifying any file on disk.

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-desktop --test ai_assistant`
Expected: FAIL.

- [x] **Step 3: Implement `apps/ng-desktop/src/ai_assistant.rs` and export from `lib.rs`**

Enforce HTTP timeout (60s), `redirect::Policy::none()`, bounded response read (`<= 2 MiB`), and clean redaction of `api_key` in `Debug`.

- [x] **Step 4: Run tests and lints**

Run: `cargo test -p ng-desktop; cargo clippy -p ng-desktop --no-deps --all-targets -- -D warnings; cargo fmt --check`
Expected: PASS (0 warnings).

- [x] **Step 5: Commit**

```powershell
git add apps/ng-desktop/
git commit -m "feat(ng-desktop): add read-only Review & Drafting AI client with explicit context preview"
```

---

### Task 5: 4-Zone Discord+GitHub Dark-Mode Shell, Design Tokens, `Ctrl+K` Palette & Zero-Trust Popovers (`apps/ng-desktop/ui`)

**Files:**
- Modify: `apps/ng-desktop/ui/index.html`
- Create: `apps/ng-desktop/ui/styles/tokens.css`
- Create: `apps/ng-desktop/ui/styles/layout.css`
- Create: `apps/ng-desktop/ui/styles/components.css`
- Create: `apps/ng-desktop/ui/src/icons.js`
- Create: `apps/ng-desktop/ui/src/bridge.js`
- Create: `apps/ng-desktop/ui/src/state.js`
- Create: `apps/ng-desktop/ui/src/syntax.js`
- Create: `apps/ng-desktop/ui/src/command_palette.js`
- Create: `apps/ng-desktop/ui/src/security_popover.js`

**Interfaces:**
- Consumes: Tauri 2 `window.__TAURI__.core.invoke` & `window.__TAURI__.event.listen` (wired in Task 7).
- Produces: Complete CSS design system (`#090B0E`, `#0E1014`, `#12151C`, `#161920`, `#262C3A`, semantic accents `#22C55E`/`#3B82F6`/`#F59E0B`/`#EF4444`, sans + monospace typography, `:focus-visible`, `prefers-reduced-motion`), 4-zone responsive desktop layout, pure-SVG icon library (zero emojis), XSS-safe DOM syntax highlighter (`syntax.js`), `Ctrl+K`/`Cmd+K` Command Palette (`command_palette.js`), and clickable `"Doğrulandı (Ed25519 + ML-DSA-65)"` Zero-Trust popover (`security_popover.js`).

- [x] **Step 1: Write UI security & static integrity checks (Rust test in `apps/ng-desktop/tests/ui_static_audit.rs` verifying Review Focus #1)**

Create a fast Rust test that inspects `tauri.conf.json` and EVERY `.html` / `.css` / `.js` file under `apps/ng-desktop/ui/`:
- Asserts `tauri.conf.json` CSP contains `default-src 'self'` and `connect-src 'none'` and omits `unsafe-inline` / `unsafe-eval`.
- Asserts NO file under `ui/` contains `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `eval(`, `new Function`, or external `http://` / `https://` script/font URLs!
- Asserts `index.html` contains all 4 layout zone landmarks (`#workspace-rail`, `#nav-sidebar`, `#main-workspace`, `#context-inspector`) and `#command-palette-modal` and `#approval-modal`.

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-desktop --test ui_static_audit`
Expected: FAIL.

- [x] **Step 3: Implement `index.html`, `styles/{tokens,layout,components}.css`, and core `ui/src/*.js` modules**

Follow all visual & UX rules from the user spec and `ui-ux-pro-max`: crisp 1px borders, low-fatigue dark anthracite surfaces (`#0E1014`, `#161920`), zero emojis in chrome, keyboard-navigable `Ctrl+K` palette, clean inline SVGs, 100% `textContent` / DOM-node rendering!

- [x] **Step 4: Run static audit test**

Run: `cargo test -p ng-desktop --test ui_static_audit`
Expected: PASS.

- [x] **Step 5: Commit**

```powershell
git add apps/ng-desktop/
git commit -m "feat(ng-desktop): build 4-zone dark-mode shell, tokens, Ctrl+K palette and Zero-Trust popover"
```

---

### Task 6: Interactive Views — Code Mode, Chat Mode, Chat↔Code Bridge, Backup Vault, Security Center, MCP Hub & Live Approval Modal (`apps/ng-desktop/ui/src/views`)

**Files:**
- Create: `apps/ng-desktop/ui/src/views/sidebar.js`
- Create: `apps/ng-desktop/ui/src/views/code_view.js`
- Create: `apps/ng-desktop/ui/src/views/chat_view.js`
- Create: `apps/ng-desktop/ui/src/views/inspector.js`
- Create: `apps/ng-desktop/ui/src/views/vault_security_view.js`
- Create: `apps/ng-desktop/ui/src/views/mcp_ai_view.js`
- Create: `apps/ng-desktop/ui/src/approval_modal.js`
- Create: `apps/ng-desktop/ui/src/main.js`

**Interfaces:**
- Consumes: `bridge.js`, `state.js`, `icons.js`, `syntax.js`, `command_palette.js`, `security_popover.js`.
- Produces: Complete interactive frontend implementing:
  - **Sidebar (`sidebar.js`):** Workspace rail switching + collapsible Repo Accordions (`Kod / Dosyalar`, `Commit Geçmişi`, `Diff`, `Repo Sohbeti`, `Yedekleme Kasası`) + encrypted `#` Ekip Kanalları + bottom Profile / Sync / Active PQC & Epoch status strip.
  - **Code Mode (`code_view.js`):** Branch/epoch selector, clickable path breadcrumb, 1-click Copy Repo ID, Sync/Fetch/Push bar, Zero-Trust `"Doğrulandı"` badge, file tree + syntax-highlighted code viewer where clicking any line opens the **"Sohbette Tartışma Başlat"** composer pre-bound to `(file_path, line)` (`ReviewComment`), unified/split Diff viewer, and Commit History list.
  - **Chat & Feed Mode (`chat_view.js`):** Real-time Discord-style encrypted chat & `"knk güncelledim"` feed, code block formatting, clickable **`#a1b2c3` inline commit cards** that open a **Split-View Diff pane** directly beside the chat without losing scroll position, system event cards (member/epoch/manifest), and 1-click **"Fetchle & İncele"**.
  - **Right Context Inspector (`inspector.js`):** Toggleable right panel switching automatically between **Team Members / Roles / Safety Numbers** (Chat Mode) and **Cryptographic Proof Summary** (Code Mode — PQC signature, CMT-4 `key_commitment`, epoch, `state_root_fingerprint`, timestamp, `+added/-removed` line counts).
  - **Backup Vault & Security Center (`vault_security_view.js`):** Server snapshots timeline, `.ngbak` export & offline Recovery Kit restore, Recovery Kit creation, Safety Number verification cards, member invite/revoke, and Strict Signing Mode toggle.
  - **AI & MCP Hub (`mcp_ai_view.js`) + Live Approval Modal (`approval_modal.js`):** Claude / Codex / Antigravity config generator & copy button, per-repo agent grants (`read`/`draft`/`write-guarded`), decrypted encrypted audit log table, transparent **Review & Drafting AI Drawer** (shows exact `AiContextPreview` before sending!), and the **Live MCP `WriteGuarded` Approval Modal** (Onayla / Reddet).

- [x] **Step 1: Extend `apps/ng-desktop/tests/ui_static_audit.rs` to assert all view modules exist, pass the zero-`innerHTML` / zero-`eval` / zero-external-URL security audit, and are imported by `main.js`**

- [x] **Step 2: Run test to verify failure**

Run: `cargo test -p ng-desktop --test ui_static_audit`
Expected: FAIL.

- [x] **Step 3: Implement all view modules (`sidebar.js`, `code_view.js`, `chat_view.js`, `inspector.js`, `vault_security_view.js`, `mcp_ai_view.js`, `approval_modal.js`, `main.js`)**

Ensure every interactive control has keyboard access, visible focus rings, `aria-label` on icon-only buttons, and zero `innerHTML` usage.

- [x] **Step 4: Run static audit test**

Run: `cargo test -p ng-desktop --test ui_static_audit`
Expected: PASS.

- [x] **Step 5: Commit**

```powershell
git add apps/ng-desktop/
git commit -m "feat(ng-desktop): implement Code/Chat views, Chat-Code bridge, Inspector, Vault, MCP Hub and Live Approval Modal"
```

---

### Task 7: Tauri 2 IPC Command Wiring, Live WebSocket Signals, Native Binary Build & Full Workspace Verification (`apps/ng-desktop`)

**Files:**
- Create: `apps/ng-desktop/src/tauri_commands.rs`
- Create: `apps/ng-desktop/src/main.rs`
- Modify: `apps/ng-desktop/src/lib.rs`
- Modify: `apps/ng-desktop/tests/desktop_backend.rs` (add end-to-end test connecting `DesktopApprovalBridge` + `DesktopIpcApprovalGate` + `McpRouter` + `DesktopBackend`!)

**Interfaces:**
- Consumes: `DesktopBackend` (Task 3), `AiAssistant` (Task 4), `DesktopApprovalBridge` (Task 2), `tauri::Manager` / `Emitter`.
- Produces: Complete compiled native Windows desktop executable `target/debug/ng-desktop.exe` (and verified `tauri::generate_handler![...]` matching every `invoke(...)` command name used in `ui/src/bridge.js` 1:1!), live WebSocket signal forwarding (`netground://repo-signal`) and live approval modal event emission (`netground://approval-requested`).

- [x] **Step 1: Add command-parity test in `ui_static_audit.rs` verifying EVERY `invoke('...')` command name in `ui/src/bridge.js` matches a registered `#[tauri::command]` in `src/tauri_commands.rs`, plus full MCP IPC live-approval E2E test in `tests/desktop_backend.rs`**

- [x] **Step 2: Run tests to verify failure**

Run: `cargo test -p ng-desktop`
Expected: FAIL.

- [x] **Step 3: Implement `src/tauri_commands.rs` and `src/main.rs`**

Register all Tauri commands, start `DesktopApprovalBridge` on startup (emitting `netground://approval-requested` events to the main window whenever an external Claude/Codex/Antigravity MCP agent requests a `WriteGuarded` action!), subscribe to active repos' WebSocket signals (`netground://repo-signal`) for live `"knk güncelledim"` notifications, and clean up `desktop_approval.json` cleanly on app exit!

- [x] **Step 4: Run full workspace verification & build native `ng-desktop` binary**

Run:
```powershell
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build -p ng-desktop
```
Expected: ALL FOUR commands exit `0` with 0 warnings, and `target/debug/ng-desktop.exe` is built cleanly!

- [x] **Step 5: Commit**

```powershell
git add apps/ng-desktop/
git commit -m "feat(ng-desktop): wire Tauri 2 commands, live WS/approval events and verify native desktop build"
```
