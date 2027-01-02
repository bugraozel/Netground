# Netground developer guide

[Back to Netground](../README.md) · [Windows prerequisites and local server setup](../README.md#build-from-source)

Run the examples in PowerShell from the repository root. After `cargo build --workspace --locked`, add the debug binaries to the current terminal's search path.

```powershell
$env:Path = "$(Resolve-Path .\target\debug);$env:Path"
```

## Peer-to-peer setup

This walkthrough uses two developer profiles and one Seed node. The Seed stores and relays signed, encrypted records without opening a developer's key vault. Replace the quoted placeholders with your own values.

### Create a project

On the owner's machine, initialize a fresh P2P profile once. Skip identity creation if you already have a P2P identity.

```powershell
ng identity init --p2p
$project = "$env:TEMP\netground-p2p-demo"
ng repo init demo --p2p --path $project
ng p2p status --path $project
```

Copy `repo_id` and `epoch0_hash` from the status output. The hash pins the project's initial membership record.

### Start the Seed and sync

In a separate terminal, run the Seed with the values from the owner. Keep the process running. By default, the Seed enforces an allowlist and storage quotas.

```powershell
ng-seed --data-dir "$env:LOCALAPPDATA\NetgroundSeed" --bind-port 9443 --allow-repo "<repo_id>:<epoch0_hash>"
```

Back in the owner's terminal, add the ticket printed by the Seed. Record local changes and sync them.

```powershell
ng p2p peer add "<seed-ticket>" --path $project
ng push --path $project
ng p2p sync --path $project
```

### Invite a teammate

1. On a fresh profile, the teammate runs `ng identity init --p2p` once, then `ng identity export-bundle --out teammate.json`. They send the public bundle to the owner over a verified channel.
2. The owner verifies the bundle, saves it outside the project, and runs the commands below. Use the Seed's node ID from the peer list for the last command.

```powershell
ng invite "$env:TEMP\teammate.json" --role member --path $project
ng p2p sync --path $project
ng p2p peer list --path $project
ng p2p ticket --peer "<seed-node-id>" --path $project
```

The owner sends the resulting clone ticket to the teammate over a verified channel. The ticket carries the initial membership hash. It cannot grant membership or decryption rights on its own.

```powershell
ng clone --p2p "<clone-ticket>" "$env:TEMP\netground-team"
```

### How changes reach your working directory

- With no peer address, `P2pClient::push` and `send_social_event` append to the local journal. With a peer, they receive remote records first and send missing records. The first online push seals offline Git commits with the current key.
- `fetch` keeps each device's changes under `refs/remotes/p2p/`. A `pull` updates the selected branch only when it can fast-forward. Merge divergent branches manually.
- `FreshBaseline` creates a new root commit and preserves the old working directory. Continue from the new root to avoid sharing the previous history again.

## Backups and recovery

Export a signed v2 archive from a P2P project. Restore into a separate directory with the local identity, even when offline.

```powershell
ng backup export --path $project --out "$env:TEMP\demo.ngbak"
ng backup restore "$env:TEMP\demo.ngbak" --to "$env:TEMP\demo-restored"
```

To restore with a recovery kit, append `--recovery "<kit-path>"` to the restore command. Server-mode v1 archives use the same restore command with a recovery kit. Keep backups and recovery material out of source control.

## Connect an MCP client

Run `ng mcp --help` for available options. If the client does not inherit your PowerShell environment, use the full path returned by `(Resolve-Path .\target\debug\ng.exe).Path` as its executable.

Review the project and requested permissions before approving access. Choose full control only if you want the client to act in that project without per-action approval. Review changes before sharing them with teammates.

## Offline Windows installer

Install Tauri CLI 2 on the build machine. The NSIS installer bundles a fixed WebView2 runtime for Windows x64 machines without WebView2 or internet access.

```powershell
Set-Location apps/ng-desktop
.\prepare-webview2.ps1
cargo tauri build --config tauri.offline.conf.json --bundles nsis
Set-Location ../..
```

The [preparation script](../apps/ng-desktop/prepare-webview2.ps1) downloads the Microsoft archive and checks its SHA-256 digest. To use a local copy, run `.\prepare-webview2.ps1 -Cabinet C:\packages\webview2.cab` in the desktop directory instead.

Find the installer under `target/release/bundle/nsis/`. For a test build, add `--debug` to the build command and look under `target/debug/bundle/nsis/`. Only the installer is needed on the target PC.

The bundled runtime receives security fixes through new app packages. Before packaging, check [Microsoft's WebView2 downloads](https://developer.microsoft.com/en-us/microsoft-edge/webview2/). Update the script's version, URL, and verified SHA-256 digest together.

## Development checks

```powershell
cargo fmt --all -- --check
cargo clippy --workspace --locked --all-targets -- -D warnings
cargo test --workspace --locked
```

For focused P2P coverage, run these tests with temporary directories, in-memory key storage, and local nodes.

```powershell
cargo test -p ng-p2p --locked --test e2e_p2p_collab
cargo test -p ng-p2p --locked --test p2p_sync_live
cargo test -p ng-seed --locked
cargo test -p ng-cli --locked --test e2e_p2p_cli
```

The [collaboration test](../crates/ng-p2p/tests/e2e_p2p_collab.rs) covers invitations and signed changes. The [live sync test](../crates/ng-p2p/tests/p2p_sync_live.rs) covers paginated transfers and live notifications.

The [Windows workflow](../.github/workflows/windows.yml) stores the CLI, server, and desktop executables as build artifacts after verification. Publishing a release is a separate step. The [Phase 4 engineering plan](superpowers/plans/2026-12-25-phase4-p2p-network.md) includes internal implementation notes.

## Windows code signing

For local and closed-beta testing, generate a self-signed Mini Dev Works certificate. The private key stays in `CurrentUser\My`. Only the public certificate is exported.

```powershell
.\scripts\new-dev-signing-cert.ps1 -ExportCerPath .\target\debug\bundle\nsis\MiniDevWorks-TestCert.cer
```

Use the printed thumbprint to sign test binaries offline.

```powershell
.\scripts\sign-windows.ps1 `
  -Files @('.\target\debug\ng-desktop.exe', '.\target\debug\ng-seed.exe') `
  -Thumbprint '<THUMBPRINT>' `
  -NoTimestamp
```

A self-signed test certificate does not establish public trust. Windows SmartScreen warnings may appear on other PCs.

The [signing script](../scripts/sign-windows.ps1) supports the following configurations.

| Signing method | Configuration |
| --- | --- |
| Windows certificate store | `NG_SIGN_THUMBPRINT` |
| PFX file | `NG_SIGN_PFX_PATH` and `NG_SIGN_PFX_PASSWORD` |
| External signing tool or cloud HSM | `NG_SIGN_COMMAND` with `%1` as the file placeholder |

Set `NG_SIGN_TIMESTAMP_URL` for timestamping. On non-PR runs, the Windows workflow signs and verifies the release binaries when both `NG_SIGN_PFX_BASE64` and `NG_SIGN_PFX_PASSWORD` secrets are configured. Otherwise it skips signing.

Never commit private keys, certificates, or passwords. The repository ignores `.pfx`, `.p12`, `.cer`, `.crt`, `.spc`, and `.pvk` files.
