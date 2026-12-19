<div align="center">

# AgDeck

[简体中文](./README.md) | **English**

[![Rust](https://img.shields.io/badge/Rust-2024%20%7C%20Ratatui%200.30-f97316?style=flat-square)](./Cargo.toml)
[![Platform](https://img.shields.io/badge/Windows%20%7C%20macOS%20%7C%20Linux-7dd3fc?style=flat-square)](#workspace-architecture)
[![License](https://img.shields.io/badge/License-GPL--3.0-a78bfa?style=flat-square)](./LICENSE)

A unified **cross-platform Rust 2024 + Ratatui 0.30** workbench (**Windows / macOS / Linux**) for the Antigravity suite (**APP / IDE / CLI `agy` / VS Code Extension**) and multi-AI Fail-Closed routing: combining **multi-exit Fail-Closed proxy control (FlClash & Clash Verge Rev)**, **TUN-free proxy launching**, **offline zero-network account switching**, **cross-platform eligibility & Orchestrator hidden-model unlocking**, and a **native cross-platform system tray companion**.

</div>

---

## Highlights

- **Native Cross-Platform Rust Core Without Python/Node.js Runtimes**: Full support across **Windows, macOS, and Linux** on bundled `rusqlite` and native OS integrations—Win32 APIs on Windows (DPAPI, Credential Manager, `GetExtendedTcpTable`, ToolHelp32, clipboard, on-demand UAC, GDI tray); macOS Keychain, Cocoa `NSStatusItem` menu-bar tray, `LaunchAgent` autostart, `pbcopy`, and `Terminal.app`; Linux `/proc` + `ss`, pure-Rust D-Bus StatusNotifierItem tray (`ksni`, zero GTK C dev dependencies), Secret Service / `0o600` AES-256-GCM fallback, XDG autostart & `.desktop` launchers, and `wl-copy`/`xclip`.
- **Strict Privilege Separation (Standard User + On-Demand Elevation)**: The TUI, tray, account switcher, and TUN-free launcher always run as a standard user. On Windows, write-protected patch/restore operations escalate on-demand via a short-lived `ShellExecuteExW("runas")` `_uac-worker` subprocess; on macOS/Linux, protected paths emit the exact `sudo` command—never elevating Antigravity itself.
- **Dual Proxy Modes (TUN-Free Direct Local Proxy OR Strict Fail-Closed Exclusive Exits)**:
  - **Direct Local Proxy Mode (`direct-local`, like `agy-powertools`)**: No SSH VPS, no Clash script injection, and no system TUN required—routes Antigravity launching, account switching, dual-window quota fetching, and OAuth directly through your local proxy port (auto-detects `7890` / `7897` / `10809` / `10808` / `2080` or custom `--mixed-port`; works with Clash, FlClash, Clash Verge, v2rayN, Mihomo, sing-box, etc.);
  - **Fail-Closed Exclusive Exit Mode (`fail-closed`)**: Supports both **FlClash** (transactional `database.sqlite` + atomic snapshots and portable builds) and **Clash Verge Rev** (chained global `profiles/Script.js`, pre-rule warnings, and Service Mode), pinning **Google / Claude / ChatGPT** (with optional shared SaaS telemetry pin disabled by default and `play.googleapis.com` routed `DIRECT` to save tunnel bandwidth) to dedicated SSH VPS or SOCKS5 exits without falling back to airport nodes on disconnect.
- **TUN-Free Launching, Full-Client Sync Switching & Dual-Window Quota Monitor**:
  - Full TUN-free proxy injection for **Antigravity APP / IDE / CLI (`agy`)** (scrubbed environment + `--proxy-server` + default telemetry opt-out & `play.googleapis.com` direct bypass + default official **Turbo auto-confirm** sync across CLI & APP/IDE exiting the `Auto` safety gate + optional `GODEBUG=http2client=0` + offline `agy-powertools` sync + cross-platform desktop launchers: Windows `.lnk`, macOS `.command`, Linux `.desktop`);
  - Account switching activates bound exits first, refreshes tokens online (with explicit `--offline` fallback), binds per-account isolated device profiles (permanently snapshotting `device_original.json` first), and synchronizes the OS keyring (Windows Credential Manager / macOS Keychain / Linux Secret Service `gemini:antigravity`), `~/.gemini/*`, plus all installed APP/IDE `state.vscdb`, `storage.json`, and `app_storage.json`;
  - Includes `account capture`, proxy-gated OAuth `login` (supporting parallel loopback callback and manual URL/code paste; OAuth credentials are supplied via `account oauth-set` in local DPAPI storage, `AGDECK_OAUTH_*` runtime env vars, or optional compile-time `AGDECK_BUILTIN_*` env vars — no hardcoded secrets in source), and `account import-token` for direct `refresh_token` import;
  - Fetches dual-window (5h + 7d) quotas and tiers via strict per-account exit isolation (deduplicated across TUI and Tray via `quota-cache.json`), with manual-only data-plane TOS ban probing (`account probe-ban`).
- **Cross-Platform Pure-Rust Patcher (`patcher-core`)**:
  - Covers Antigravity APP (auth + `ineligible->inexigible` dual gate + protected-region guard), IDE (`main.js` + 2.9+ bundled backend/loader), CLI `agy` (x64/ARM64 multi-gate + embedded service auth), VS Code extension (1.12/1.13+ compressed loader & legacy fallback), and independent **Orchestrator hidden-model unlock** (in-place equal-length embedded ZIP `main.js` recompression + Go `AtomicGateGroup`);
  - Cached read-only `(path, size, mtime_ns)` drift inspection tracking main files, backups, bundled loaders, and `~/.gemini/bin/agy`, plus integrity-checked backup restores (`--force` override supported).
- **Modern Desktop TUI & Dynamic System Tray**:
  - `agdeck` / `agdeck.exe` (CUI): [CqShell](https://github.com/ZyphrZero/CqShell)-inspired Ratatui 0.30 grouped two-column workbench (organized into **Core Routing / Antigravity Zone / AgDeck System**, with cross-platform per-data-dir **single-instance console enforcement** that focuses the existing terminal window instead of opening duplicates, full mouse click/wheel + dual-pane 2D keyboard navigation, side-by-side Mode A / Mode B proxy selector, visual SSH/SOCKS5/OAuth forms, external SSH port takeover, `/` & `Ctrl+K` command palette, live 8-palette × 8-style preview drawer `T` with `Esc` revert, `Shift+S` masked credential card, `?`/`F1` help overlay, 3-stage logs `G`/`F2` & interactive **full-screen log viewer** `V`, native OS clipboard + OSC 52 copy, instant `zh-CN`/`en-US` toggle `L`) + full `--json` CLI with redacted secrets;
  - `agdeck-tray` / `agdeck-tray.exe` (cross-platform internal background helper stored under `bin/` in packaged builds — users only ever launch `agdeck`): native **Windows** Win32 + GDI colored quota-bar tray, native **macOS** Cocoa `NSStatusItem` menu-bar tray (accessory policy, no Dock icon), and native **Linux** pure-Rust StatusNotifierItem tray (`ksni` over D-Bus, works on GNOME AppIndicator / KDE Plasma / Waybar / XFCE with zero GTK C dependencies). Auto-started quietly with `agdeck` and automatically replaces outdated builds, supports cross-platform sign-in autostart (Windows `HKCU\Run` / macOS `LaunchAgents` / Linux XDG `autostart`), single-instance locking, grouped menus (console and TUN-free launchers first, active account 5h and 7d quotas, account and exit selectors, external SSH takeover, and release checks), a 32×32 folded A icon with a **green**, **amber**, or **gray** status base, and direct shortcut launching;
  - **Automatic GitHub Release Update Checker**: TUI and System Tray asynchronously check `ZyphrZero/AgDeck` latest stable Releases in the background (deduplicated via `update-cache.json` with a 6-hour cache TTL and 30-minute error backoff; prefers the local proxy port when open with automatic direct HTTPS fallback, and optionally honors `GITHUB_TOKEN`). When a newer version is available, badges appear in the TUI top bar, Settings view, tray tooltip, and tray context menu with one-click Release page opening; toggleable via `[5] Tray & Settings` or `agdeck config set --auto-check-updates false`;
  - `ag-patcher`: standalone cross-platform patcher CLI for Windows, Linux, and macOS (ARM64 & x64).
- **Cross-Platform Encrypted Local Vault (No Cloud Sync)**: Local configs, vaults, and cross-process locks live under `%LOCALAPPDATA%\AgDeck\` (Windows), `~/Library/Application Support/AgDeck/` (macOS), or `$XDG_DATA_HOME/agdeck` (Linux). Sensitive secrets are protected with DPAPI on Windows and AES-256-GCM on macOS/Linux (master key stored in macOS Keychain / Linux Secret Service with an automatic `0o600` local keyfile fallback), and automated SSH password handshakes pass secrets strictly in-memory over a local Named Pipe (Windows) or `0o600` Unix Domain Socket (macOS/Linux). Cross-machine migration uses **PBKDF2-HMAC-SHA256 + AES-256-GCM** `.agbundle` packages with hidden interactive prompts or environment variables.

---

## Workspace Architecture

```text
AgDeck/
├── crates/
│   ├── app-core/         # TOML config, Windows DPAPI / Unix AES-GCM local vault, PBKDF2 bundles, i18n, locks, quota cache
│   ├── patcher-core/     # Cross-platform PE64/ELF64/Mach-O patcher, Orchestrator ZIP/Go engine, cached drift watch
│   ├── proxy-core/       # Multi-exit SSH/SOCKS5 manager, Clash JS, FlClash rusqlite, Clash Verge, OS TCP/proc, Askpass & probes
│   ├── account-core/     # Cross-platform OS keyring, ~/.gemini writers, state.vscdb sync, device isolation, OAuth & quotas
│   └── runtime-core/     # APP/IDE/CLI TUN-free launcher, quota service, atomic switcher, OS shortcuts/autostart & elevation bridge
└── apps/
    ├── ag-cli/           # agdeck (cross-platform Ratatui 0.30 TUI + --json CLI + hidden _uac-worker)
    ├── ag-tray/          # agdeck-tray (Windows Win32/GDI + macOS Cocoa + Linux ksni native system tray)
    └── ag-patcher-cli/   # ag-patcher (standalone cross-platform patcher CLI)
```

---

## Quick Start

### Build from Source

Requires **Rust 1.92+** (Edition 2024) on Windows, macOS, or Linux (Linux tray uses pure-Rust `ksni` with zero GTK/libappindicator C dev dependencies):

**Windows (PowerShell):**

```powershell
# Build release binaries and assemble the single-entry package in dist\AgDeck\
.\scripts\package-release.ps1
```

**macOS / Linux (Bash):**

```bash
# Build release binaries and assemble the single-entry package in dist/AgDeck/
./scripts/package-release.sh

# Also create a distributable .tar.gz archive (with LICENSE and READMEs)
./scripts/package-release.sh --archive

# macOS only: build a Universal Binary (arm64 + x86_64 via lipo) and archive it
./scripts/package-release.sh --universal --archive
```

**macOS** users can double-click `dist/AgDeck/AgDeck.app` in Finder to start the menu bar icon without opening Terminal or showing a Dock icon. Click the icon and select **Open AgDeck Console**. macOS may ask for permission to control Terminal on first use. You can move the app on its own. Put it in its final location before enabling sign-in autostart in the console settings. The packaging script creates an ad hoc signature without Apple notarization.

Run **`dist/AgDeck/agdeck`** (or **`dist\AgDeck\agdeck.exe`** on Windows) to open the console and automatically start the tray by default. On macOS, `agdeck` and `bin/agdeck-tray` are relative symlinks into the app bundle. Keep the directory structure intact to use those commands.

```text
dist/AgDeck/
├── AgDeck.app/           # macOS menu bar app containing both tray and console
├── agdeck(.exe)          # Console (auto-starts & auto-updates tray)
└── bin/
    ├── agdeck-tray(.exe) # Internal system tray & direct shortcut launcher helper
    └── ag-patcher(.exe)  # Standalone patcher CLI (optional)
```

### Common Commands

```powershell
# Launch the interactive Ratatui workbench (auto-starts system tray icon by default)
agdeck

# Control the cross-platform system tray icon & sign-in autostart directly
agdeck tray status
agdeck tray start
agdeck tray stop
agdeck tray autostart on

# Check GitHub Releases, auto-download & verify SHA-256 to replace binaries, or open Releases (--force / --json supported)
agdeck update check
agdeck update check --force --json
agdeck update apply                            # Auto-download platform Release archive, verify SHA-256 & atomically replace binaries
agdeck update open
agdeck config set --auto-check-updates true    # Enable/disable background auto-check in TUI & Tray

# Status & configuration (structured --json supported across subcommands)
agdeck status --remote
agdeck status --json
agdeck config show --json
agdeck config set --proxy-mode direct-local --mixed-port 7890   # Direct TUN-free local proxy (no SSH required)
agdeck config set --proxy-mode fail-closed --client-type flclash --force-http1 true
agdeck config set --turbo-auto-confirm true                     # Default ON: syncs CLI (always-proceed) & APP/IDE (TURBO) while exiting Auto gate (false reverts to manual review)

# Multi-exit Fail-Closed operations
agdeck exit add-ssh --id vps-la --name "LA VPS" --host 203.0.113.10 --port 22 --user root --with-password  # Optional DPAPI-encrypted SSH password (or AGDECK_SSH_PASS) for auto key-push & login
agdeck exit init-ssh-key --push              # Optional: manually generate Ed25519 key & push pubkey (non-interactive when SSH password is saved)
# Leave password omitted for a masked stdin prompt, or pass via AGDECK_SOCKS_PASS
agdeck exit add-socks5 --id home-us --name "US Home" --host 127.0.0.1 --port 10808
agdeck exit enable                           # Add --takeover-ssh if an external ssh.exe holds the port
agdeck exit probe
agdeck exit disable        # Disconnect exit while keeping Fail-Closed lock active
agdeck exit restore-all    # Disconnect and remove Fail-Closed routing script

# Account capture, OAuth/token import, dual-window quotas, device profiles & switching
agdeck account capture                        # Capture currently active system account
agdeck account oauth-set --client personal    # Store OAuth Client ID/Secret encrypted in local DPAPI (or set AGDECK_OAUTH_* env vars)
agdeck account login --client personal        # Proxy-routed OAuth login (supports --manual callback paste)
agdeck account import-token                   # Import refresh_token via masked prompt or --stdin
agdeck account quota --all --refresh          # Refresh 5h/7d quotas with strict per-account exit isolation
agdeck account probe-ban 1                    # Manual single data-plane TOS ban probe
agdeck account device show                    # Inspect original baseline & per-account device fingerprints
agdeck account bind-exit 1 --exit home-us
agdeck account switch 1                       # Switch exit -> refresh token -> sync all clients/device -> TUN-free launch (add --offline to skip refresh)
agdeck account restore-backup --index 0       # Restore a specific Keyring backup safely

# TUN-free launch & CLI (agy) proxy wrapper
agdeck launch --target app
agdeck launch --target ide
agdeck shortcut create --target app
agdeck run agy -- --version
agdeck env --shell pwsh | Invoke-Expression

# Suite patcher & Orchestrator unlock (on-demand UAC escalation)
agdeck patch status
agdeck patch apply --target all
agdeck patch orchestrator --target app
agdeck patch restore --target app             # Validates backup integrity; add --force to override

# Standalone cross-platform patcher CLI (Windows / Linux / macOS)
ag-patcher status
ag-patcher apply --target all
ag-patcher orchestrator --target app
ag-patcher restore --target app

# Encrypted cross-machine backup (prompts without echo, or reads AGDECK_BUNDLE_PASSPHRASE)
agdeck vault export backup.agbundle
agdeck vault import backup.agbundle
```

---

## TUI Keyboard Shortcuts

| Key | Action |
| --- | --- |
| `H` / `1`–`5` / `Tab` / `Shift+Tab` | Switch between **Core Routing (Overview / Exits)**, **Antigravity Zone (Accounts / Patcher / Launch)**, and **AgDeck System (Tray & Settings)** |
| `↑` `↓` / `→` `←` / `Enter` / `Esc` | Navigate list; press `→` to focus right-pane action buttons with 2D arrows + `Enter`/`Space` to run, `Esc`/`←` to return |
| `/` or `Ctrl+K` | Open global command palette (fuzzy filter & execute) |
| `T` | Open palette × UI style drawer (`Tab` switch column, `B` transparent bg, `Enter` save, `Esc` revert) |
| `L` | Toggle Simplified Chinese / English live and persist |
| `Shift+S` | Open masked credential card (`C` copy local proxy URL) |
| `G` / `F2` / `V` | `G`/`F2` cycles Drawer -> Full-Screen -> Fold; `V` opens the **Full-Screen Log Viewer** directly (`↑↓`/`PgUp`/`PgDn`/`Home`/`End`, `Y` copy, `L` load disk history, `C` clear, `B` drawer) |
| `?` / `F1` | Open keyboard shortcuts & workflow help overlay |
| `[` / `R` / `Q` | Toggle sidebar / refresh live state / quit safely |

---

## Build & Verify

```powershell
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release --workspace
```

---

## License & Acknowledgments

Licensed under the **GNU General Public License v3.0** — see [LICENSE](./LICENSE).

- TUI visual design and palette × style architecture inspired by [ZyphrZero/CqShell](https://github.com/ZyphrZero/CqShell) (GPL-3.0);
- Multi-account full-client switching workflow, device fingerprint isolation, race-free hot-switch sequence, and quota query design inspired by [lbjlaq/Antigravity-Manager](https://github.com/lbjlaq/Antigravity-Manager) (CC BY-NC-SA 4.0);
- Binary eligibility gates and embedded renderer ZIP unlock techniques adapted from [trustybird/AvenCores-open-antigravity-patcher](https://github.com/trustybird/AvenCores-open-antigravity-patcher) (GPL-3.0) and upstream community research.
