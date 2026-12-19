<div align="center">

# AgDeck

**简体中文** | [English](./README_EN.md)

[![Rust](https://img.shields.io/badge/Rust-2024%20%7C%20Ratatui%200.30-f97316?style=flat-square)](./Cargo.toml)
[![Platform](https://img.shields.io/badge/Windows%20%7C%20macOS%20%7C%20Linux-7dd3fc?style=flat-square)](#workspace-架构)
[![License](https://img.shields.io/badge/License-GPL--3.0-a78bfa?style=flat-square)](./LICENSE)

面向 **Antigravity 全家桶（APP / IDE / CLI `agy` / VS Code 扩展）** 与多 AI 服务的跨平台统一 Rust 工作台（**Windows / macOS / Linux**）：集成 **多出口严格防漏路由（FlClash / Clash Verge Rev）**、**免 TUN 代理启动**、**离线零网络多账号切换**、**全架构资格与 Orchestrator 模式隐藏模型解限**以及 **三端原生系统托盘助手**。

</div>

---

## 核心特性

- **零第三方运行时依赖的跨平台 Rust 核心**：无需安装 Python 或 Node.js，完整支持 **Windows / macOS / Linux**。核心数据通路直连原生能力——FlClash SQLite 使用内置 `rusqlite`；Windows 端直连 Win32 API（DPAPI / 凭据管理器 / TCP 表 / ToolHelp32 / 剪贴板 / 按需 UAC / GDI 托盘）；macOS 端直连 Keychain / `NSStatusItem` 原生菜单栏托盘 / `LaunchAgent` 开机自启 / `pbcopy` / `Terminal.app`；Linux 端直连 `/proc` + `ss` / 纯 Rust D-Bus StatusNotifierItem 托盘（`ksni`，零 GTK C 依赖）/ Freedesktop Secret Service + `0o600` AES-256-GCM 密钥回退 / XDG 自启与 `.desktop` 快捷方式 / `wl-copy`/`xclip`。
- **权限严格隔离（普通权限常驻 + 按需提权）**：主 TUI 控制台、系统托盘、切号与免 TUN 启动始终以**普通用户权限**运行；Windows 仅在对受保护安装目录写入解限补丁或还原备份时按需通过 `ShellExecuteExW("runas")` 拉起短命提权子进程 `_uac-worker`，macOS/Linux 在遇到系统目录权限不足时直接给出精准的 `sudo` 命令，绝不向 Antigravity 传染高权限。
- **双代理工作模式（免 TUN 本地直连 / 多出口严格防漏，按需一键切换）**：
  - **免 TUN 本地代理直连模式（`direct-local`，类似 `agy-powertools`）**：无需自建 SSH VPS、无需修改 Clash 脚本、无需开启系统 TUN，直接指向本机代理端口（默认自动探测 `7890` / `7897` / `10809` / `10808` / `2080` 或手动指定，兼容 FlClash / Clash Verge / v2rayN / Mihomo / sing-box），即刻使用免 TUN 启动、多账号切换、双窗额度监控、补丁解限与系统托盘；
  - **专属出口严格防漏模式（`fail-closed`）**：同时兼容 **FlClash**（`database.sqlite` 事务 + 原子快照与精准还原，支持便携版）与 **Clash Verge Rev**（全局扩展脚本 `profiles/Script.js` 链式保留原用户脚本 + 前置规则告警 + Service Mode 兼容），保护 **Google / Claude / ChatGPT**（可选锁定共享 SaaS 遥测，默认关闭且默认将 `play.googleapis.com` 直连绕过以节省通道流量），支持多组 SSH VPS / SOCKS5 出口预设与账号专属出口绑定，断连即阻断、绝不回落机场节点。
- **全端免 TUN 启动、全端同步切号与双窗额度监控**：
  - **Antigravity APP / IDE / CLI (`agy`)** 全量支持免 TUN 代理注入（洁净环境变量 + `--proxy-server` + 默认关闭本地遥测与 `play.googleapis.com` 直连防耗流 + 默认同步双端官方 **Turbo 自动确认**（退出 `Auto` 送审门控）+ 可选 `GODEBUG=http2client=0` + `agy-powertools` 离线对齐 + 跨平台桌面快捷方式：Windows `.lnk` / macOS `.command` / Linux `.desktop`）；
  - 切号支持先切绑定出口、切前刷新访问令牌（网络异常时支持显式 `--offline` 离线回退）、每账号隔离设备指纹绑定（首次自动备份 `device_original.json` 基线），并全端同步系统凭据库（Windows 凭据管理器 / macOS Keychain / Linux Secret Service `gemini:antigravity`）、`~/.gemini/*`、以及所有已安装的 APP/IDE `state.vscdb` / `storage.json` / `app_storage.json`；
  - 支持 `account capture` 捕获本机已登录账号、浏览器 OAuth 登录（自动回调与手动粘贴回调 URL/Code 并行；OAuth 凭据通过 `account oauth-set` 写入本地 DPAPI 加密库、`AGDECK_OAUTH_*` 运行期环境变量或可选编译期 `AGDECK_BUILTIN_*` 环境变量提供，源码不含硬编码密钥）及 `account import-token` 直接导入 `refresh_token`；
  - 严格按账号绑定出口隔离拉取控制面 5h / 7d 双窗额度与订阅等级（TUI 与托盘通过 `quota-cache.json` 共享并自动去重），提供独立的人工 TOS 封禁探测 `account probe-ban`。
- **跨平台纯 Rust 解限内核（`patcher-core`）**：
  - 完整覆盖 Antigravity APP（认证 + `ineligible->inexigible` 双门控 + 受保护段完整性校验）、IDE（`main.js` + 2.9+ 捆绑后端与加载器）、CLI `agy`（x64/ARM64 全多门控 + 内嵌服务认证门控）、VS Code 扩展（1.12/1.13+ 压缩加载器与旧版兼容）及独立 **Orchestrator 模式隐藏模型解限**（内嵌 ZIP `main.js` 原地等长重压缩 + Go `AtomicGateGroup`）；
  - 基于 `(path, size, mtime_ns)` 的只读缓存巡检（覆盖主文件、备份、捆绑加载器与 `~/.gemini/bin/agy` 后端），文件未变零开销，自动更新导致补丁漂移时立刻提醒；还原备份前强制校验完整性与大小（`--force` 可覆盖）。
- **现代桌面 TUI 与动态状态系统托盘**：
  - `agdeck` / `agdeck.exe`（CUI）：参考 [CqShell](https://github.com/ZyphrZero/CqShell) 的 Ratatui 0.30 分区双栏工作台（侧栏清晰划分为 **通用底座 / Antigravity 专属 / AgDeck 系统** 3 大分区共 6 页，内置三端同数据目录**控制台单实例唯一性检测**——重复打开或点击托盘时自动前置已有控制台窗口而非弹出重复窗口；全面支持鼠标点击/滚轮与纯键盘双栏 2D 方向键操控、双工作模式可视化单选对比、可视化 SSH/SOCKS5/OAuth 表单、外部 SSH 端口占用检测与确认接管、`/` & `Ctrl+K` 命令面板、8 配色 × 8 UI 样式实时预览抽屉 `T` + `Esc` 撤销、`Shift+S` 脱敏凭据卡、`?`/`F1` 帮助面板、三段式日志展开 `G`/`F2` 与交互式**全屏日志查看器** `V`、原生系统剪贴板 + OSC 52 复制、中英实时切换 `L`）+ 全子命令 `--json` 输出（凭据全脱敏）；
  - `agdeck-tray` / `agdeck-tray.exe`（跨平台内部后台托盘组件，发布包统一收纳在 `bin/` 下，日常无需单独点击）：**Windows** 原生 Win32 + GDI 彩色进度条托盘、**macOS** 原生 `NSStatusItem` 菜单栏托盘（无 Dock 图标）、**Linux** 纯 Rust StatusNotifierItem (`ksni` over D-Bus，兼容 GNOME AppIndicator / KDE Plasma / Waybar / XFCE，零 GTK 依赖）。打开 `agdeck` 时默认自动静默拉起并在发现旧版本/旧路径托盘时无感热替换，支持三端开机自启（Windows `HKCU\Run` / macOS `LaunchAgents` / Linux XDG `autostart`）、单实例保护、分组托盘菜单（置顶控制台和免 TUN 启动入口，主菜单展示当前账号的 5h 和 7d 剩余额度，子菜单用于切换账号和出口，保留外部 SSH 接管及版本检查）、32×32 折线 A 图标（底座**绿**表示正常，**黄**表示出口、代理或补丁需要关注，**灰**表示防漏未锁或直连端口未监听）以及快捷方式零黑窗直启；
  - **GitHub Release 自动版本检测**：TUI 与系统托盘在启动及后台定时静默检查 `ZyphrZero/AgDeck` 最新正式 Release（通过 `update-cache.json` 共享 6 小时缓存与 30 分钟失败退避，避免触达 GitHub API 限流；优先走本地代理并自动回退直连，可选读取 `GITHUB_TOKEN` 环境变量），发现新版本时在 TUI 顶栏、设置页、托盘悬浮提示与托盘菜单中清晰提醒，并支持一键打开 Release 下载页；可在 `[5] 托盘与设置` 或 `agdeck config set --auto-check-updates false` 关闭自动检测；
  - `ag-patcher`：独立跨平台（Windows / Linux / macOS x64 & ARM64）纯解限 CLI。
- **跨平台本机加密存储（不依赖网盘同步）**：数据目录默认收敛于 Windows `%LOCALAPPDATA%\AgDeck\`、macOS `~/Library/Application Support/AgDeck/`、Linux `$XDG_DATA_HOME/agdeck`（`~/.local/share/agdeck`）；敏感凭据（`refresh_token`、SSH/SOCKS5 密码、Keyring 备份）在 Windows 经 DPAPI 加密，在 macOS/Linux 经 AES-256-GCM 加密（主密钥托管于 macOS Keychain / Linux Secret Service，无桌面密钥环时回退至 `0o600` 本地密钥文件），且 SSH 自动化认证全程通过本机 Named Pipe（Windows）或 `0o600` Unix Domain Socket（macOS/Linux）内存传递密码、永不落盘。跨机迁移提供 **PBKDF2-HMAC-SHA256 + AES-256-GCM** `.agbundle` 加密包。

---

## Workspace 架构

```text
AgDeck/
├── crates/
│   ├── app-core/         # 配置 TOML、Windows DPAPI / Unix AES-GCM 本地保险库、PBKDF2 迁移包、双语词典、进程锁与额度缓存
│   ├── patcher-core/     # 跨平台纯 Rust 解限与 Orchestrator ZIP/Go 引擎 + (size, mtime) 缓存巡检
│   ├── proxy-core/       # 多出口管理、Clash JS 渲染、FlClash rusqlite、Clash Verge 链式脚本、三端 TCP/进程、Unix/Win Askpass 与探针
│   ├── account-core/     # 三端系统凭据读写、~/.gemini 原子写入、state.vscdb 双写、设备指纹隔离、代理 OAuth 与额度抓取
│   └── runtime-core/     # APP/IDE/CLI 免 TUN 启动、分流额度服务、防竞态切号编排、三端快捷方式/托盘自启与提权桥
└── apps/
    ├── ag-cli/           # agdeck（跨平台 Ratatui 0.30 TUI + --json CLI + 隐藏 _uac-worker）
    ├── ag-tray/          # agdeck-tray（Windows Win32/GDI + macOS Cocoa + Linux ksni 三端原生系统托盘）
    └── ag-patcher-cli/   # ag-patcher（跨平台独立解限 CLI）
```

---

## 快速上手

### 从源码构建

需要 **Rust 1.92+**（Edition 2024），支持在 Windows、macOS、Linux 直接编译（Linux 托盘基于纯 Rust `ksni`，无需安装 GTK / libappindicator 开发包）：

**Windows（PowerShell）：**

```powershell
# 一键编译 Release 并组装单入口发布目录 dist\AgDeck\
.\scripts\package-release.ps1
```

**macOS / Linux（Bash）：**

```bash
# 一键编译 Release 并组装单入口发布目录 dist/AgDeck/
./scripts/package-release.sh

# 同时生成可分发的 .tar.gz 压缩包（含 LICENSE 与 README）
./scripts/package-release.sh --archive

# macOS 专属：构建 Apple Silicon + Intel 通用二进制（需已安装两个 rustup target）
./scripts/package-release.sh --universal --archive
```

**macOS** 可以在 Finder 双击 `dist/AgDeck/AgDeck.app`，直接在顶部菜单栏显示状态图标，不打开终端或占用 Dock。点击图标，选择「打开 AgDeck 控制台」。首次使用时 macOS 可能会请求控制「终端」的权限。应用包可独立移动，建议先放到固定位置，再从控制台的「托盘与设置」开启登录启动。构建脚本使用本地临时签名，未做 Apple 公证。

也可以运行 **`dist/AgDeck/agdeck`**（Windows 为 **`dist\AgDeck\agdeck.exe`**）打开控制台，默认自动拉起托盘。macOS 的 `agdeck` 和 `bin/agdeck-tray` 是指向应用包内程序的相对符号链接，使用这些命令时请保留整个目录结构。

```text
dist/AgDeck/
├── AgDeck.app/           # macOS 菜单栏应用，内含控制台和托盘
├── agdeck(.exe)          # 启动控制台，自动拉起/更新系统托盘
└── bin/
    ├── agdeck-tray(.exe) # 内部后台系统托盘与快捷方式直启组件
    └── ag-patcher(.exe)  # 独立解限 CLI（可选）
```

> 开发者在 `target/release/` 或 `target/debug/` 中直接运行平铺产物也同样兼容。

### 日常使用命令

```powershell
# 启动现代 TUI 工作台（默认自动静默拉起任务栏系统托盘图标）
agdeck

# 独立控制系统托盘与开机自启（Windows Run / macOS LaunchAgent / Linux XDG autostart）
agdeck tray status
agdeck tray start
agdeck tray stop
agdeck tray autostart on

# 检测 GitHub Release 新版本、自动拉取校验并替换更新，或打开下载页（支持 --force / --json）
agdeck update check
agdeck update check --force --json
agdeck update apply                            # 自动下载当前平台 Release、校验 SHA-256 并事务替换本地程序
agdeck update open
agdeck config set --auto-check-updates true    # 开启或关闭启动/托盘自动检测更新

# 统一状态快照与配置读写（均支持 --json 自动化）
agdeck status --remote
agdeck status --json
agdeck config show --json
agdeck config set --proxy-mode direct-local --mixed-port 7890   # 免 TUN 本地代理直连（无需 SSH，直接走 7890 端口）
agdeck config set --proxy-mode fail-closed --client-type flclash --force-http1 true
agdeck config set --turbo-auto-confirm true                     # 默认开启：同步 CLI (always-proceed) 与桌面端 (TURBO) 并退出 Auto 门控（false 切回手动确认且保持非 Auto）

# 多出口防漏操作
agdeck exit add-ssh --id vps-la --name "LA VPS" --host 203.0.113.10 --port 22 --user root --with-password  # 密码经 DPAPI 加密，开启出口时自动生成/推送公钥或直连（也可设 AGDECK_SSH_PASS）
agdeck exit init-ssh-key --push              # 可选：手动生成 Ed25519 密钥并向当前活跃 SSH 出口推送公钥（已存密码时自动无交互推送）
# 密码留空时交互式无回显输入，或通过环境变量 AGDECK_SOCKS_PASS 传入
agdeck exit add-socks5 --id home-us --name "US Home" --host 127.0.0.1 --port 10808
agdeck exit enable                           # 外部 ssh.exe 占端口时可加 --takeover-ssh 安全接管
agdeck exit probe
agdeck exit disable        # 断通道并保持防漏锁死
agdeck exit restore-all    # 彻底卸载防漏脚本

# 账号捕获、登录/导入、双窗额度、指纹隔离与切号
agdeck account capture                        # 捕获当前系统已登录账号入库
agdeck account oauth-set --client personal    # 将 OAuth Client ID/Secret 加密存入本机 DPAPI（也可通过 AGDECK_OAUTH_* 环境变量传入）
agdeck account login --client personal        # 强制走代理的浏览器 OAuth 登录（支持 --manual 手动粘贴回调）
agdeck account import-token                   # 遮罩输入或 --stdin 直接导入 refresh_token
agdeck account quota --all --refresh          # 按账号绑定出口严格隔离刷新全部 5h/7d 额度
agdeck account probe-ban 1                    # 手动执行单次数据面 TOS 封禁探测
agdeck account device show                    # 查看原始基线与各账号独立设备指纹
agdeck account bind-exit 1 --exit home-us
agdeck account switch 1                       # 切出口 -> 刷新令牌 -> 全端双写与指纹同步 -> 免 TUN 启动（加 --offline 可跳过联网刷新）
agdeck account restore-backup --index 0       # 按编号安全恢复 Keyring 历史备份

# 免 TUN 启动与 CLI (agy) 代理包装
agdeck launch --target app
agdeck launch --target ide
agdeck shortcut create --target app
agdeck run agy -- --version
agdeck env --shell pwsh | Invoke-Expression

# 全家桶解限与 Orchestrator 解锁（自动按需 UAC 提权）
agdeck patch status
agdeck patch apply --target all
agdeck patch orchestrator --target app
agdeck patch restore --target app             # 校验备份完整性；异常时可加 --force

# 独立跨平台解限 CLI（Windows / Linux / macOS）
ag-patcher status
ag-patcher apply --target all
ag-patcher orchestrator --target app
ag-patcher restore --target app

# 跨电脑加密迁移（不传 --passphrase 时提示无回显输入，也支持 AGDECK_BUNDLE_PASSPHRASE）
agdeck vault export backup.agbundle
agdeck vault import backup.agbundle
```

---

## TUI 常用快捷键

| 按键 | 功能 |
| --- | --- |
| `H` / `1`–`5` / `Tab` / `Shift+Tab` | 切换 **通用底座（总览 / 出口） / Antigravity 专属（账号 / 补丁 / 免 TUN 启动） / AgDeck 系统（托盘与设置）** |
| `↑` `↓` / `→` `←` / `Enter` / `Esc` | 左侧列表选择；按 `→` 进入右侧按钮区并支持 2D 方向键选按钮 + `Enter`/`空格` 执行，`Esc`/`←` 返回左侧 |
| `/` 或 `Ctrl+K` | 打开全局命令面板（模糊过滤执行） |
| `T` | 打开配色方案 × UI 样式实时预览抽屉（`Tab` 切栏、`B` 透明背景、`Enter` 保存、`Esc` 撤销） |
| `L` | 实时切换简体中文 / English 并持久化 |
| `Shift+S` | 打开脱敏凭据卡（`C` 复制本地代理地址） |
| `G` / `F2` / `V` | `G`/`F2` 三段循环日志（底部抽屉 -> 全屏日志 -> 收起）；`V` 一键进入**全屏日志查看器**（支持 `↑↓`/`PgUp`/`PgDn`/`Home`/`End`、`Y` 复制、`L` 读历史文件、`C` 清屏、`B` 退回底部） |
| `?` / `F1` | 打开快捷键与工作流帮助弹窗 |
| `[` / `R` / `Q` | 折叠侧栏 / 立即刷新状态 / 安全退出 |

---

## 许可证与致谢

本项目采用 **GNU General Public License v3.0** 开源许可，详见 [LICENSE](./LICENSE)。

- TUI 视觉体系与配色×样式架构参考自 [ZyphrZero/CqShell](https://github.com/ZyphrZero/CqShell)（GPL-3.0）；
- 多账号全端同步切号流程、设备指纹隔离、防竞态热切顺序与额度拉取思路参考自 [lbjlaq/Antigravity-Manager](https://github.com/lbjlaq/Antigravity-Manager)（CC BY-NC-SA 4.0）；
- 二进制门控与内嵌渲染器 ZIP 解限原理承继自 [trustybird/AvenCores-open-antigravity-patcher](https://github.com/trustybird/AvenCores-open-antigravity-patcher)（GPL-3.0）及社区上游研究。

## 友情链接

- [**LINUX DO**](https://linux.do/) — 新的理想型社区，真诚、友善、团结、专业，欢迎一起交流 Linux、开源项目与开发技术。
