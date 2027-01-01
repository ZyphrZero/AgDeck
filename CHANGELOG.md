# Changelog

本文件记录 **AgDeck** 的所有重要变更。

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本 2.0.0](https://semver.org/lang/zh-CN/)。

## [Unreleased]

## [0.3.1] - 2027-01-01

### Added

- **专属出口断开自动重连选项 (`app-core`, `proxy-core`, `ag-tray`, `ag-cli`)**：
  - 在 `ProxyConfig` 中新增 `auto_reconnect_exit`（默认开启），并在 `tunnel-state.json` 中持久化已激活出口的守护状态与指数退避计数（`5s -> 10s -> 20s -> 40s -> 60s`）；
  - 当已开启的专属出口因网络波动、休眠唤醒或超时意外断开时，后台通过进程锁去重执行静默重连与防漏校验；手动执行「断开出口」「离线仅锁防漏」或「全部恢复」时自动解除守护，绝不与手动断连冲突，亦不强杀 `PortOccupied` 外部进程；
  - 在系统托盘右键菜单、TUI `[1] 出口与防漏` 列表 / `/` 命令面板及 CLI（`agdeck config set --auto-reconnect-exit true|false`）三处提供统一开关。

### Changed

- **任务栏托盘图标仅检测出口连接 (`ag-tray`, `ag-cli`)**：
  - 移除 `ag-tray` 对 `patcher-core` 的依赖及周期性地区解锁补丁巡检，托盘图标颜色与右键菜单不再体现地区解锁/补丁告警，仅准确反映出口连接状态（绿=已连通、黄=出口断开/异常、灰=未启用/防漏未锁）。

## [0.3.0] - 2026-12-19

### Added

- **跨平台 GitHub Release 自动拉取与事务替换自更新 (`runtime-core/updater.rs`, `ag-cli`, `ag-tray`)**：
  - 新增 `agdeck update apply`（别名 `install` / `self`，支持 `--force`、`--no-restart-tray`、`--json`），同时在 TUI `[5] 托盘与设置`、命令面板与三端原生系统托盘菜单中提供一键自动更新入口；
  - 自动匹配当前平台官方发布包（自动排除独立 `ag-patcher` 包），通过 `SHA256SUMS.txt` 或 GitHub Asset Digest 强制校验 SHA-256，内置纯 Rust `.zip` / `.tar.gz` 安全解包与路径穿越防护；
  - 自动识别单入口目录（`bin/`）、扁平目录、macOS `AgDeck.app` Bundle 与 Cargo 构建目录（默认保护构建目录，需 `--force` 覆盖），支持 Windows 运行中可执行文件重命名旁路替换、启动时自动清理残留旧二进制，以及更新前后系统托盘平滑停启与单实例重试交接。
- **`patcher-core` 跨平台二进制镜像与交叉引用层 (`image.rs`)**：统一解析 PE64、ELF64（支持 `.shstrtab` 节名解析与无节头 `PT_LOAD` 回退）、Mach-O 64 及 Fat/Universal (`0xCAFEBABE`) 多架构切片，提供 `file_off <-> VA` 双向地址映射、可执行代码段枚举，以及 x64 RIP-relative 与 ARM64 `ADRP + ADD/LDR` / `ADR` 交叉引用扫描。
- **`patcher-core` 零拷贝 Go `pclntab` 符号表解析器 (`pclntab.rs`)**：原生支持 Go 1.18/1.19 (`0xFFFFFFF0`) 与 Go 1.20+ (`0xFFFFFFF1`) 格式，实现 `pcHeader.textStart`、`runtime.firstmoduledata` 锚点探测与 `.text`/`__text` 段基址三级 `textStart` 恢复；支持精确后缀匹配、闭包族匹配（如 `handleAuthResult.func*`）及 `O(log n)` 文件偏移反查所属函数 (`func_containing_file_off`)。
- **`patcher-core` 指令级语义解析与动态机器码合成 (`semantic.rs`, `arm64_codec.rs`)**：接入 `iced-x86`（x64 解码/编码）与零外部依赖 `arm64_codec`（AArch64 解码/编码与分支目标提取），在函数级作用域内支持 `Unpatched` / `Patched` 双态语义识别与动态补丁合成：
  - `authclient.(*PersonalAuthValidator).Validate`（APP 与 CLI 内嵌认证，x64 / ARM64）：自适应任意指针寄存器、短/近条件跳转形态与栈槽位移漂移；
  - `backend.IneligibilityFromResult` 与 `(*ServerBackend).handleAuthResult.func*`（CLI 资格检查，x64 / ARM64）：自适应结构体基址寄存器、暂态重试检查顺序与跳转距离；
  - `backend.(*AuthStatus).EligibilityError`（CLI 资格错误置空，x64 / ARM64）：基于函数入口识别任意栈帧大小序言并动态合成零返回值序列；
  - `store.newOrchestratorRole`（CLI Orchestrator 隐藏模型解限三门控组，x64）：通过 `runtime.memequal` 调用目标定位分区过滤点，动态提取帧大小 `FRAME`、循环下标栈槽 `SLOT` 与内层 `continue` 相对位移 `rel8` 实时合成补丁字节，告别因栈槽漂移反复手工追加版本签名组。
- **`patcher-core` 覆盖区间内部跳转目标安全护栏**：在合成多字节指令补丁前自动扫描目标函数内全部分支落点，若待覆盖区间的内部字节存在跳转目标则主动拒绝合成，确保控制流安全。
- **`ag-patcher diagnose` 只读深度诊断子命令 (`diagnose.rs`, `ag-patcher-cli`)**：支持 `--target app|ide|cli|vscode|all`、`--path <FILE>` 与 `--json`，输出容器架构切片、Go `pclntab` 元数据、关键业务函数区间、各门控命中层级（语义解析 / 函数作用域签名 / 可执行段签名）及门控异常时的排障定位信息。
- **文档**：补充 Antigravity APP `2.42.0` 与 `agy` CLI `1.6.1` 布局、函数偏移与门控实机复验记录，并更新中英文 README 自更新命令说明。

### Changed

- **`patcher-core` 分级门控解析管线 (`scan.rs`, `gates.rs`, `targets.rs`)**：升级为“函数内指令级语义解析 -> 函数作用域字节签名回退 -> 可执行段范围字节签名回退”三级解析机制；`PatchWrite` 支持动态拥有的补丁字节 (`Cow<'static, [u8]>`)，保持与 `.agybak` 备份还原及 `(path, size, mtime_ns)` 状态巡检缓存完全兼容。
- **`patcher-core` 全容器受保护代码段完整性校验 (`arch.rs`)**：`protected_ranges` 从仅检查 PE64 `.text` 扩展为覆盖 PE64、ELF64、Mach-O 64 及 Fat 多切片的全部可执行代码段。
- **`runtime-core` OAuth 客户端自动发现去重 (`oauth_discovery.rs`)**：迁移至 `patcher_core::image` 共享容器解析与 PC-relative 交叉引用扫描实现，移除约 370 行重复解析逻辑。

## [0.2.3] - 2026-12-18

### Fixed

- **`patcher-core`**：新增 `agy` CLI 1.6.0 `store.newOrchestratorRole` 栈槽适配门控 (`cli_orch_cmp_x64_v160` / `ORCH_X64_V160_GROUP`)，收紧 1.5.31 门控匹配边界，并完成 Antigravity APP 2.41.3 复验。

## [0.2.2] - 2026-12-15

### Fixed

- **`patcher-core`**：适配 Antigravity APP 2.41.1（放宽 x64 认证门控 `disp32` 栈槽通配）与 `agy` CLI 1.5.31（放宽 `EligibilityError` 栈帧字节并新增 `v1531` Orchestrator 门控组），允许跨版本 `AtomicGateGroup` 容忍非当前版本组的部分命中。

## [0.2.1] - 2026-12-15

### Added

- **免 TUN 启动与隐私防护**：新增本地遥测默认关闭（`telemetry opt-out`）与 `play.googleapis.com` 直连防耗流、双端官方 Turbo 自动确认同步，以及账号切换二次确认保护。
- **文档**：新增 `agy` 工具安全审查与 Sonar 机制静态逆向技术分析文档。

## [0.2.0] - 2026-12-14

### Added

- **账号与额度链路**：移植多目标账号登录与防竞态全端同步切号管线，跟踪当前活跃账号选择，支持通过 `aicode` 解析 Antigravity 2.x 订阅等级并自动修复新旧颠倒的 OAuth 客户端配置。
- **系统托盘与跨平台打包**：重设计三端托盘动态状态图标并统一原生菜单结构；新增 macOS `AgDeck.app` 菜单栏应用包封装并加固托盘生命周期管理。
- **`patcher-core`**：新增 ARM64 `w4` 认证门控、内嵌认证门控、备用 x64 认证门控及 CLI 对齐辅助函数门控支持。

### Fixed

- **CI**：收敛平台专属声明作用域以通过 Windows Clippy 严格检查。

## [0.1.0] - 2026-12-09

### Added

- **AgDeck 首个跨平台正式版**：提供 Windows / macOS / Linux 纯 Rust 统一工作台（`agdeck` TUI/CLI、`agdeck-tray` 原生系统托盘、`ag-patcher` 独立解限工具），集成 `direct-local` 免 TUN 直连与 `fail-closed` 多出口严格防漏路由、SSH Askpass 自动化隧道、PE64/Mach-O/ELF64 本地 OAuth 客户端自动发现、双窗额度监控、本机加密凭据库及 GitHub Release 版本更新检测。

[Unreleased]: https://github.com/ZyphrZero/AgDeck/compare/v0.3.1...HEAD
[0.3.1]: https://github.com/ZyphrZero/AgDeck/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/ZyphrZero/AgDeck/compare/v0.2.3...v0.3.0
[0.2.3]: https://github.com/ZyphrZero/AgDeck/compare/v0.2.2...v0.2.3
[0.2.2]: https://github.com/ZyphrZero/AgDeck/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/ZyphrZero/AgDeck/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/ZyphrZero/AgDeck/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ZyphrZero/AgDeck/releases/tag/v0.1.0
