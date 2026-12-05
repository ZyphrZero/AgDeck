<div align="center">

# AgDeck

[简体中文](./README.md) | **English**

[![Rust](https://img.shields.io/badge/Rust-2024%20%7C%20Ratatui%200.30-f97316?style=flat-square)](./Cargo.toml)
[![Platform](https://img.shields.io/badge/Windows%20Workbench%20%7C%20Cross--Platform%20Patcher-7dd3fc?style=flat-square)](#workspace-architecture)
[![License](https://img.shields.io/badge/License-GPL--3.0-a78bfa?style=flat-square)](./LICENSE)

A unified **Rust 2024 + Ratatui 0.30** workbench for the Antigravity suite (**APP / IDE / CLI `agy` / VS Code Extension**) and multi-AI Fail-Closed routing: combining **multi-exit Fail-Closed proxy control (FlClash & Clash Verge Rev)**, **TUN-free proxy launching**, **offline zero-network account switching**, **cross-platform eligibility & Orchestrator hidden-model unlocking**, and a **zero-flash HiDPI Windows system tray companion**.

</div>

---

## Highlights

- **Native Rust Core Without Python/Node.js Runtimes**: Core workflows run directly on bundled `rusqlite` (FlClash SQLite) and native Win32 APIs (`CredReadW/WriteW`, DPAPI `CryptProtectData`, `GetExtendedTcpTable`, ToolHelp32 process inspection, native clipboard, `ShellExecuteExW`, `Shell_NotifyIconW`), plus SIMD `memchr` binary scanning. Minimal OS helpers are invoked only at system boundaries (`ssh`/`curl` for tunnels & probes, `icacls` for ACL tightening, Windows `.lnk` creation, and optional Git Bash for `ipforai.cc/sh`).
- **Strict Privilege Separation (Standard User + On-Demand UAC)**: The TUI, tray, account switcher, and TUN-free launcher always run as a standard user. Only write-protected patch/restore operations escalate on-demand via a short-lived `ShellExecuteExW("runas")` `_uac-worker` subprocess (forwarding the invoking user home for Over-the-Shoulder UAC)—never elevating `Antigravity.exe`.
- **Multi-Exit Fail-Closed Routing + Optional Account Binding**:
  - Supports both **FlClash** (transactional `database.sqlite` + atomic snapshots and portable builds) and **Clash Verge Rev** (chained global `profiles/Script.js`, pre-rule warnings, and Service Mode), protecting **Google / Claude / ChatGPT / shared telemetry** without falling back to airport nodes on disconnect;
  - Save multiple SSH VPS / SOCKS5 exit profiles, optionally bind accounts to dedicated exits, and switch accounts atomically (`precondition check -> graceful stop -> switch & verify bound exit -> lossless DPAPI backup & offline credential write -> TUN-free proxied relaunch`).
- **TUN-Free Launching & Offline Account Switching**:
  - Full TUN-free proxy injection for **Antigravity APP / IDE / CLI (`agy`)** (scrubbed environment + `--proxy-server` + optional `GODEBUG=http2client=0` + offline `agy-powertools` sync + zero-flash desktop `.lnk` shortcuts);
  - Offline switching writes Windows Credential Manager (`gemini:antigravity`, with 2560-byte payload guard) and `~/.gemini/*`—never contacting the network during switch and never touching IDE `state.vscdb` or device fingerprints. Includes `account capture` to import the currently signed-in account, and proxy-gated OAuth `login` behind the Fail-Closed check.
- **Cross-Platform Pure-Rust Patcher (`patcher-core`)**:
  - Covers Antigravity APP (auth + `ineligible->inexigible` dual gate + protected-region guard), IDE (`main.js` + 2.9+ bundled backend/loader), CLI `agy` (x64/ARM64 multi-gate + embedded service auth), VS Code extension (1.12/1.13+ compressed loader & legacy fallback), and independent **Orchestrator hidden-model unlock** (in-place equal-length embedded ZIP `main.js` recompression + Go `AtomicGateGroup`);
  - Cached read-only `(path, size, mtime_ns)` drift inspection tracking main files, backups, bundled loaders, and `~/.gemini/bin/agy`, plus integrity-checked backup restores (`--force` override supported).
- **Modern Desktop TUI & Dynamic System Tray**:
  - `agdeck.exe` (CUI): [CqShell](https://github.com/ZyphrZero/CqShell)-inspired Ratatui 0.30 grouped two-column workbench (organized into **Core Routing / Antigravity Zone / AgDeck System**, full mouse click/wheel + dual-pane 2D keyboard navigation, visual SSH/SOCKS5/OAuth forms, external SSH port takeover, `/` & `Ctrl+K` command palette, live 8-palette × 8-style preview drawer `T` with `Esc` revert, `Shift+S` masked credential card, `?`/`F1` help overlay, 3-stage logs `G`/`F2` & interactive **full-screen log viewer** `V`, Win32 clipboard + OSC 52 copy, instant `zh-CN`/`en-US` toggle `L`) + full `--json` CLI with redacted secrets;
  - `agdeck-tray.exe` (windowless GUI subsystem): auto-started quietly with `agdeck` by default (controllable from `[5] Tray & Settings` with optional HKCU Windows sign-in autostart), single-instance guard, background-cached grouped context menu (dedicated **Antigravity Zone** section & external SSH takeover), crisp 32x32 HiDPI 3-color status badge icon (**Green**: locked + healthy exit/proxy + 0 patch alerts; **Yellow**: locked + exit issue or patch drift; **Gray**: Fail-Closed unlocked), automatic `TaskbarCreated` recovery, and zero-flash desktop shortcut launcher;
  - `ag-patcher`: standalone cross-platform patcher CLI for Windows, Linux, and macOS (ARM64 & x64).
- **Local DPAPI Vault (No OneDrive Sync)**: All configs, vaults, and cross-process locks live under `%LOCALAPPDATA%\AgDeck\` with Windows DPAPI encryption (`secrets.dpapi`, `accounts.vault`) and pre-move ACL tightening. Cross-machine migration uses **PBKDF2-HMAC-SHA256 + AES-256-GCM** `.agbundle` packages with hidden interactive prompts or environment variables so secrets stay out of shell history.

---

## Workspace Architecture

```text
AgDeck/
├── crates/
│   ├── app-core/         # TOML config, Windows DPAPI, PBKDF2+AES-GCM bundles, i18n catalogs, process lock, legacy migration
│   ├── patcher-core/     # Cross-platform PE64/ELF64/Mach-O patcher, Orchestrator ZIP/Go engine, cached drift watch
│   ├── proxy-core/       # Multi-exit SSH/SOCKS5 manager, Clash JS renderer, FlClash rusqlite, Clash Verge scripts, Win32 TCP/process & probes
│   ├── account-core/     # Win32 CredReadW/WriteW, ~/.gemini atomic writers, DPAPI vault & capture, proxy-routed OAuth login
│   └── runtime-core/     # APP/IDE/CLI TUN-free launcher, agy-powertools sync, zero-flash .lnk shortcuts, on-demand UAC bridge
└── apps/
    ├── ag-cli/           # agdeck.exe (Ratatui 0.30 TUI + --json CLI + hidden _uac-worker)
    ├── ag-tray/          # agdeck-tray.exe (windowless dynamic-icon system tray & shortcut helper)
    └── ag-patcher-cli/   # ag-patcher (standalone cross-platform patcher CLI)
```

---

## Quick Start

### Build from Source

Requires **Rust 1.88+** (Edition 2024):

```powershell
cargo build --release --workspace
```

Binaries are produced in `target\release\`: `agdeck.exe`, `agdeck-tray.exe`, and `ag-patcher.exe`.

### Migrate from Legacy Tools

Import existing `FlClash-VPS-Switch` and `switch.js` data into the local DPAPI vault (omitting paths auto-probes common default locations; remove old plaintext files afterwards):

```powershell
.\target\release\agdeck.exe migrate `
  --settings-ini "<path-to-FlClash-VPS-Switch>\settings.ini" `
  --accounts-json "<path-to-legacy-data>\accounts.json" `
  --switch-js "<path-to-switch-script>\switch.js"
```

> **Note (OAuth Login Prerequisite)**: This repository never embeds Google OAuth client secrets. Before running `agdeck account login`, import your OAuth client credentials via `agdeck migrate --switch-js <path>` or `agdeck account oauth-set --client personal --client-id <ID>`—or use `agdeck account capture` to capture your currently signed-in account with zero OAuth secret configuration.

### Common Commands

```powershell
# Launch the interactive Ratatui workbench (auto-starts system tray icon by default)
agdeck

# Control the Windows system tray icon & sign-in autostart directly
agdeck tray status
agdeck tray start
agdeck tray stop
agdeck tray autostart on

# Status & configuration (structured --json supported across subcommands)
agdeck status --remote
agdeck status --json
agdeck config show --json
agdeck config set --client-type flclash --force-http1 true

# Multi-exit Fail-Closed operations
agdeck exit add-ssh --id vps-la --name "LA VPS" --host 203.0.113.10 --port 22 --user root
agdeck exit init-ssh-key --push              # Generate Ed25519 key & push pubkey to active SSH exit
# Leave password omitted for a masked stdin prompt, or pass via AGDECK_SOCKS_PASS
agdeck exit add-socks5 --id home-us --name "US Home" --host 127.0.0.1 --port 10808
agdeck exit enable                           # Add --takeover-ssh if an external ssh.exe holds the port
agdeck exit probe
agdeck exit disable        # Disconnect exit while keeping Fail-Closed lock active
agdeck exit restore-all    # Disconnect and remove Fail-Closed routing script

# Offline account capture, switching & exit binding
agdeck account capture                        # Capture currently active system account
agdeck account login --client personal        # Requires imported OAuth client; routed via proxy
agdeck account bind-exit 1 --exit home-us
agdeck account switch 1                       # Switch exit -> offline credential write -> TUN-free launch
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
- Binary eligibility gates and embedded renderer ZIP unlock techniques adapted from [AvenCores-open-antigravity-patcher](https://github.com/AvenCores-open-antigravity-patcher) (GPL-3.0) and upstream community research.
