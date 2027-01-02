<img src="apps/ng-desktop/icons/icon.png" width="64" height="64" alt="">

# Netground

Netground is a Windows workspace for teams building software with Git. Sync encrypted project changes, discuss them in channels, and choose what AI assistants can do in each project.

[Download for Windows x64](https://github.com/bugraozel/Netground/releases/download/v0.1.0-alpha.1/Netground_0.1.0_x64-setup.exe) · [Release notes and checksums](https://github.com/bugraozel/Netground/releases/tag/v0.1.0-alpha.1) · [Developer guide](docs/development.md) · [Türkçe](README.tr.md)

> **Alpha** · Use a test project and keep a separate backup. Independent security review, cross-network testing on physical devices, and user acceptance testing are still pending.

## Install on Windows

The **v0.1.0-alpha.1** installer includes WebView2 and works offline. It uses a self-signed test certificate, so Windows SmartScreen may display a warning. Compare the SHA-256 hash with the [release notes](https://github.com/bugraozel/Netground/releases/tag/v0.1.0-alpha.1) before running the installer.

If the app opens in Turkish, go to **Ayarlar → Görünüm → Dil** and select **English**. Some advanced screens may still appear in Turkish.

## Working with a team

- **Share code.** Connect directly to peers or run a server. An optional Seed node stores encrypted updates so teammates can sync at different times.
- **Review changes.** Compare branches, inspect diffs, and pull changes into your working directory. If histories diverge, you decide how to merge them.
- **Coordinate work.** Discuss changes in project channels, share files, and link work items. Roles control access. Labels such as *Backend* and *Design* describe responsibilities and grant no permissions.
- **Connect AI assistants.** Grant a Model Context Protocol (MCP) client access to a specific project. Require approval for actions or explicitly grant full control. Full control allows actions without individual prompts. You can revoke access while the client is connected.

## Build from source

Build the desktop app from source on **Windows x64** with Git, Rust 1.95 or later, Visual Studio C++ Build Tools, the Windows SDK, and Microsoft Edge WebView2.

For a first run, try a local server and a disposable project. To work directly with peers, follow the [peer-to-peer setup](docs/development.md#peer-to-peer-setup) instead. Choose a setup before creating your identity.

**1. Build and start the local server** in PowerShell. Leave this window open.

```powershell
git clone https://github.com/bugraozel/Netground.git
Set-Location Netground
cargo build --workspace --locked
.\target\debug\netground-server.exe
```

**2. Open a second PowerShell window** in the cloned `Netground` directory. Run `ng identity init` only once, on a new profile.

```powershell
$env:Path = "$(Resolve-Path .\target\debug);$env:Path"
ng identity init --server http://127.0.0.1:8443
ng repo init demo --path "$env:TEMP\netground-demo"
.\target\debug\ng-desktop.exe
```

**3. Select the same server** at `http://127.0.0.1:8443` in the desktop app.

The server writes `netground-server.db` and `netground-blobs/` in its working directory. Keep these files out of Git and store your recovery kit separately. Use HTTPS before exposing the server beyond localhost.

## Guides and support

- [Sync with a teammate and restore backups](docs/development.md#peer-to-peer-setup)
- [Connect an MCP client](docs/development.md#connect-an-mcp-client)
- [Build an offline Windows installer](docs/development.md#offline-windows-installer)
- [Run the tests](docs/development.md#development-checks) · [Sign Windows builds](docs/development.md#windows-code-signing)

[Report a bug](https://github.com/bugraozel/Netground/issues/new?template=bug_report.md) or [suggest a feature](https://github.com/bugraozel/Netground/issues/new?template=feature_request.md). Issues are public. Remove private project content, credentials, invitation tickets, and personal information before posting.

## Licensing

| Component | License |
| --- | --- |
| Core libraries and command-line client | [Apache License 2.0](LICENSE-APACHE) |
| Desktop app, server, and Seed | [Functional Source License 1.1 with Apache 2.0 as the future license](LICENSE-FSL.md) |

Copyright 2026 [Mini Dev Works](https://minidevworks.com/netground/)
