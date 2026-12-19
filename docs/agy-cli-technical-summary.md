# Antigravity CLI (`agy`) 1.5.21 / 1.5.22 技术分析总结（双链路架构与多门控维护基线）

> **采样日期**：2026-12-02  
> **目标样本**：Windows x64 `agy.exe` `1.5.21` / `1.5.22`（本机目录 `C:\Users\Administrator\AppData\Local\agy\bin\agy.exe`）及 `google-antigravity/antigravity-cli` `1.5.22` 官方全平台 8 个发布包  
> **对应 Patcher 基线**：`Open AG Patcher` v1.4.0  
> **分析方式**：纯只读静态分析（PE64 / ELF64 / Mach-O 节段头、Go `pclntab`、控制流反汇编、Protobuf 描述符与 Authenticode 证书目录），未修改本机安装目录或运行中进程。  
> **2026-12-15 更新**：新增 [第 7 节 1.5.31 适配记录](#7-新版本适配记录15312026-12-15)（`EligibilityError` 栈帧变化、`newOrchestratorRole` Orchestrator 三门控迁移、`resolve_multi_all` 版本组容错）。

---

## 1. 版本、全平台构建矩阵与单体融合架构

### 1.1 官方发布包矩阵与编译特征

上游发布源为 `google-antigravity/antigravity-cli`（自动更新服务 `https://antigravity-cli-auto-updater-974169037036.us-central1.run.app`，默认后端接口 `https://daily-cloudcode-pa.googleapis.com`）。每个版本同步提供 **8 个平台/架构构建包**，采用 Google 内部工具链 `go1.28-20261102-RC01 cl/1012564305 +298f53e483`（开启 `GOEXPERIMENT=boringcrypto,nogolistexportnewformat`）编译：

| 归档包名 / 样本 | 二进制格式与架构 | 解压后大小 | 代码签名状态 | 备注 / SHA-256 |
| --- | --- | --- | --- | --- |
| `agy_cli_windows_x64.zip` (`1.5.22`) | PE32+ x86-64 (`0x8664`) | 250,377,928 B (238.78 MiB) | `CN=Google LLC` Authenticode (`SecurityDir` 非空) | `8e631bf61272f62311feae6e02bb4981e086b1186a460d05c9e11959090a5fe3` |
| `agy_cli_windows_x64.zip` (`1.5.21` 对照) | PE32+ x86-64 (`0x8664`) | 248,598,808 B (237.08 MiB) | `CN=Google LLC` Authenticode (`SecurityDir` 非空) | `937cb9ae141b4ff2e0488bbdfe348e534728f5a16fff3241b162b6d23a4c74e4` |
| `agy_cli_windows_arm64.zip` (`1.5.22`) | PE32+ ARM64 (`0xAA64`) | ~226.1 MiB | `CN=Google LLC` Authenticode | 覆盖 Windows on ARM |
| `agy_cli_linux_x64.tar.gz` (`1.5.22`) | ELF64 PIE x86-64 (`e_machine=62`) | ~272.2 MiB | 无 OS 强签名 | 动态链接 `glibc` |
| `agy_cli_linux_x64_musl.tar.gz` (`1.5.22`) | ELF64 Static x86-64 (`e_machine=62`) | ~244.1 MiB | 无 OS 强签名 | 静态链接 `musl`（只读数据与代码共段） |
| `agy_cli_linux_arm64.tar.gz` (`1.5.22`) | ELF64 PIE AArch64 (`e_machine=183`) | ~255.0 MiB | 无 OS 强签名 | 动态链接 `glibc` |
| `agy_cli_linux_arm64_musl.tar.gz` (`1.5.22`) | ELF64 Static AArch64 (`e_machine=183`) | ~230.9 MiB | 无 OS 强签名 | 静态链接 `musl` |
| `agy_cli_mac_x64.tar.gz` (`1.5.22`) | Mach-O 64 x86-64 (`0x01000007`) | ~232.1 MiB | Apple Developer ID 签名 | 修改后需 ad-hoc 重签名 |
| `agy_cli_mac_arm64.tar.gz` (`1.5.22`) | Mach-O 64 ARM64 (`0x0100000C`) | ~222.4 MiB | Apple Developer ID 签名 | 修改后需 ad-hoc 重签名 |

### 1.2 单体融合架构与多端复用关系

与 **Antigravity APP** 将前端 Electron（`app.asar`）与后端 `language_server` 分离不同，`agy` 是高度融合的**单一静态 Go 可执行文件**，内部同时打包了三大子系统：

1. **`jetski/cortex/*`**：Agent 推理循环、工具执行、MCP 客户端与会话状态机；
2. **`jetski/language_server/*`**：完整内嵌的语言与网关服务（含 `authclient`、`codeassistclient`、`remotecontrol`），与 **Antigravity APP** 的 `language_server` 共享同一套 `google3/third_party/jetski/language_server` 源码树；
3. **`jetski/cli/*`**：终端交互 TUI（`cli/model`）、会话与认证管理（`cli/store`）、单次打印/管道模式（`cli/printmode`，即 `agy -p`）、本地后端桥接（`cli/backend`）、ACP 协议服务（`cli/acp/server`）、远程视图（`agy remote-control`）及多智能体编排（`cli/swarm`）。

**跨端角色复用**：
- **独立终端运行**：用户直接安装的 **Antigravity CLI**（`agy` / `agy.exe`）；
- **IDE 与扩展捆绑后端**：**Antigravity IDE 2.9+**（通过内置 `extensions/agy/vscode/extension.js`）以及 **Google Antigravity VS Code 扩展 1.12 / 1.13+** 在首次运行和后台轮询时，均会下载同一套单体二进制到 `~/.gemini/bin/agy` 作为底层守护进程。这意味着针对 `~/.gemini/bin/agy` 必须**同时解除内嵌 `language_server` 门控与 CLI 门控**，并在外层 `extension.js` 注入防覆写保护。

---

## 2. `agy.exe` 二进制布局与地址换算（PE64 `1.5.22` 基线）

### 2.1 PE64 节表与跨格式差异

Windows x64 `agy.exe`（`1.5.22`）的 `ImageBase` 为 `0x140000000`，共 14 个节（不含 `.rsrc` 版本资源表，但 PE Optional Header 的 `DataDirectory[4]` 即 `IMAGE_DIRECTORY_ENTRY_SECURITY` 非空）：

| 节名 | 文件偏移范围 (`raw`) | 原始大小 (Bytes) | 相对虚拟地址 (`RVA`) | 虚拟地址 (`VA`) | 权限 | 说明 |
| --- | --- | ---: | --- | --- | --- | --- |
| `.text` | `0x00000600 .. 0x04858000` | 75,856,384 | `0x00001000` | `0x000140001000` | `XR` | Go 机器码（含 CLI 与内嵌 `language_server` 全部门控） |
| `.rdata` | `0x04858000 .. 0x0ca57a00` | 136,313,344 | `0x04859000` | `0x000144859000` | `R` | 只读字符串池、Go `pclntab`、Protobuf 描述符与 struct tags |
| `.data` | `0x0ca57a00 .. 0x0d894a00` | 14,929,920 | `0x0ca59000` | `0x00014ca59000` | `RW` | 可写全局数据 |
| `.pdata` | `0x0d894a00 .. 0x0da90000` | 2,078,208 | `0x0fb70000` | `0x00014fb70000` | `R` | x64 栈展开与异常处理表 |
| `protodes` | `0x0da96200 .. 0x0daa1800` | 46,592 | `0x0fd78000` | `0x00014fd78000` | `R` | 附加 Protobuf 描述符段 |
| `.reloc` | `0x0daa1800 .. 0x0dcc7200` | 2,251,264 | `0x0fd84000` | `0x00014fd84000` | `R` | ASLR 基址重定位表 |

**地址换算与符号表定位**：
- `.text` 段内：`text_rel = file_off - 0x600`，`RVA = text_rel + 0x1000 = file_off + 0xa00`，`VA = 0x140000000 + RVA`（`1.5.21` 与 `1.5.22` 的 `.text` 起始文件偏移均为 `0x600`）。
- **Go `pclntab`**：`1.5.22` 位于文件偏移 `0x05c48dc0`（magic `0xfffffff1`，`nfunc = 230,905`，`nfiles = 7,479`，`funcnameOff = 0x48`，`pclnOff = 0x26e4740`）；对照样本 `1.5.21` 位于 `0x05b85a60`（`nfunc = 229,135`，`nfiles = 7,448`）。
- **跨平台容器差异**：
  - **Linux ELF64 (`musl` vs `glibc`)**：`linux_*_musl` 静态构建将只读数据合并进了带 `PF_X` 标志的可执行 `PT_LOAD` 段（因此在非可执行段统计 `b"ineligible"` 时，`musl` 为 `0` 处、`glibc` 为 `13` 处、Windows/macOS 为 `29` 处）。这也是 `agy` 补丁全部采用精准机器码签名而非数据段字符串全局替换的重要原因。
  - **macOS Mach-O 64**：对修改后的已签名 Mach-O 页面使用 `mmap` 映射读取可能触发内核 `CODESIGNING SIGKILL`，因此扫描器在 `darwin` 平台统一回退至内存流 `f.read()`，并在原子写回后立即执行 `codesign --force --sign -`。

---

## 3. `agy` 双链路认证与资格校验架构

由于 `agy` 同时承担原生终端客户端与内嵌 `language_server` 后端双重职责，其内部存在**两条相互独立的认证与地区/资格校验链路**。

### 3.1 双链路全局调用拓扑

```mermaid
flowchart TD
    subgraph ChainA["链路 A：CLI 终端 / TUI / 打印模式 (jetski/cli/*)"]
        Init["(*ServerBackend).handleAuthResult"] --> Closure["(*ServerBackend).handleAuthResult.func1"]
        Closure -->|"+0x080"| Retry["validateEligibilityWithRetry"]
        Retry --> SrvVal["(*ServerBackend).ValidateAndOnboardAccount"]
        Closure -->|"+0x0a0 (1.5.21+ 新增)"| Trans["isTransientEligibilityErr"]
        Trans -->|"*AuthResult 驻留于 RCX / X0"| GateOuter["外层门控: CLI_GATE_X64_RCX / ARM64_W2"]
        GateOuter -->|"未修补且 HasValidAuth=0 时直落失败路径"| GateInner["内层门控: IneligibilityFromResult (RAX / W4 / W8)"]
        GateInner -->|"封装 Eligibility check failed 写入 [status+0x30]"| StatusField["AuthStatus.Err 字段"]
        StatusField --> GateExit["出口汇聚门控: (*AuthStatus).EligibilityError"]
        GateExit --> C1["store.(*Manager).waitForEligibility"]
        GateExit --> C2["store.(*Manager).userInputLoop"]
        GateExit --> C3["store.(*Manager).initAuth.func1"]
        GateExit --> C4["printmode.waitForEligibility (agy -p)"]
        GateExit --> C5["entrypoints.classifyModels"]
    end

    subgraph ChainB["链路 B：内嵌服务与捆绑后端 (remote-control / acp / IDE 2.9+ / VS Code 1.12+)"]
        Loader["IDE / VS Code extension.js acquire()"] -->|".agybak 防覆写守卫"| Bin["~/.gemini/bin/agy 或 agy remote-control"]
        Bin --> RPC["language_server.(*Server).GetAuthStatus"]
        RPC --> AC["authclient.(*AuthClient).GetAuthStatus"]
        AC --> PVal["(*PersonalAuthValidator).Validate"]
        PVal -->|"CLI_EMBEDDED_AUTH_GATE / MANAGER_GATE"| HasValid["强制写入 HasValidAuth = 1"]
    end

    SrvVal --> SharedOnboard["authclient.ValidateAndOnboardAccount"]
    PVal --> SharedOnboard
    SharedOnboard --> CloudAPI["(*CodeAssistClient).fetchLoadCodeAssistResponse"]
```

### 3.2 链路 A 详解：原生 CLI 的三层资格拦截（为何单点补丁在 1.5.21+ 失效）

在 `1.5.21` / `1.5.22` 中，原生 CLI（交互式 TUI、`agy -p` 打印模式、模型列表分类）的资格判定由 `cli/backend` 发起，并经 `(*AuthStatus).EligibilityError` 分发至 5 个下游阻塞点：

1. **远端校验与 `1.5.21+` 瞬态错误重试重构**：
   - `(*ServerBackend).handleAuthResult` 异步拉起闭包 `(*ServerBackend).handleAuthResult.func1`（`1.5.22` win_x64 `file 0x2e42b00`，函数体 `0x7c0` 字节）。
   - `+0x080` 调用 `validateEligibilityWithRetry`，内部委托 `authclient.ValidateAndOnboardAccount` 请求 `LoadCodeAssistResponse`。
   - `+0x0a0` 调用 `1.5.21` 新增的 `isTransientEligibilityErr`：当重试耗尽仍遇瞬态网络波动时清空 `res, err`，避免把临时断网锁死为账号无资格。**但正是这次新增调用改变了 Go 编译器在外层闭包中的寄存器分配**——在 x86-64 上返回值 `res *AuthResult` 不再位于 `RAX`，而是驻留在 **`RCX`**。
2. **第一层拦截（外层闭包内联检查 — `CLI_GATE_X64_RCX` / `CLI_GATE_ARM64_W2`）**：
   - `+0x1ca` 先检查 `err != nil`（非空则跳至 `+0x5b8` 写入 `"Eligibility check failed: %w"`）。
   - `+0x1d2`（win_x64 文件偏移 `0x2e42cd2`）对 `RCX` 中的 `*AuthResult` 做内联快速放行判断：
     `test rcx, rcx; je +0x21e; cmp byte ptr [rcx+8], 0; jne +0x214; mov rax, rcx`。
   - **单点补丁失效根因**：旧版补丁器仅匹配 `cmp byte ptr [rax+8], 0`（仅修补内层 `IneligibilityFromResult`）。在 `1.5.21+` 中，当 `res.HasValidAuth == 0` 时，外层 `[rcx+8]` 检查不跳转而落入失败分支：它调用 `IneligibilityFromResult(res)` 取回文本后，**根本不检查返回字符串是否为空**，直接在 `+0x308..+0x3ef` 执行 `fmt.Errorf("Eligibility check failed: %s", msg)` 并写入 `[status+0x30]`（`status.Err`），导致终端依然被拦截！
3. **第二层拦截（内层提取函数 — `IneligibilityFromResult`）**：
   - 位于 `file 0x2e00c00`（大小 `0x1c0`），内部检查 `res == nil` 或 `res.HasValidAuth != 0`（x64 为 `[rax+8]`）。
   - **ARM64 `1.5.22` 寄存器漂移**：在 `1.2.7–1.5.21` 的 ARM64 构建中，该函数使用 `w4` 读取 `[x0, #8]` 并紧跟 `ldp x4, x5, [x0, #0x48]`；而在 `1.5.22` 中，Go 1.28 编译器将其重分配为 **`w8`** 并紧跟 `ldp x8, x9, [x0, #0x48]`（`08 a4 44 a9`），若未新增 `CLI_GATE_ARM64_W8` 会导致该辅助函数漏检。
4. **第三层汇聚防线（状态出口 — `(*AuthStatus).EligibilityError`）**：
   - 位于 `file 0x2e009e0`（x64 大小 `0x220`，ARM64 大小 `0x1f0`），负责读取 `[status+0x30]` 处的 `error` 接口（Go 双字接口 `(itab, data)`）并返回给下游全部 **5 个消费点**：
     1. `cli/store.(*Manager).waitForEligibility`：会话初始化阻塞等待；
     2. `cli/store.(*Manager).userInputLoop`：交互式 TUI 主输入循环；
     3. `cli/store.(*Manager).initAuth.func1`：启动期认证回调同步；
     4. `cli/printmode.waitForEligibility`：`agy -p` 非交互打印/脚本管道模式；
     5. `cli/entrypoints.classifyModels`：可用模型等级划分。
   - 在 `(*AuthStatus).EligibilityError` 函数入口直接覆写返回零值 `nil` error（x64: `xor eax, eax; xor ebx, ebx; ret`；ARM64: `mov x0, xzr; mov x1, xzr; ret`），从唯一出口彻底阻断任何残留的资格错误传播。

### 3.3 链路 B 详解：内嵌 `language_server` 与 IDE / VS Code 捆绑后端

当 `agy` 运行于服务模式时，控制流绕开 `cli/backend`，直接进入内嵌的 `jetski/language_server`：
- **触发场景**：
  1. 执行 `agy remote-control`（启动本地 Hub / 浏览器远程控制视图）或 `agy acp`；
  2. **Antigravity IDE 2.9+** 或 **VS Code 扩展 1.12 / 1.13+** 启动 `~/.gemini/bin/agy` 并通过 ConnectRPC 调用 `GetAuthStatus`。
- **门控位置**：`language_server.(*Server).GetAuthStatus` → `authclient.(*AuthClient).GetAuthStatus` → `authclient.(*PersonalAuthValidator).Validate`（`1.5.22` win_x64 `file 0x2656940`，门控偏移 `0x2656a14`）。该指令序列与 **Antigravity APP** 的 `MANAGER_GATE` 完全一致（将 `[rax+8]` / `[x0,#8]` 处的 `HasValidAuth` 强制置为 `1`）。
- **外部加载器守卫（IDE 2.9+ / VS Code 1.12+）**：宿主扩展中的压缩函数 `acquire()` 在解析出本地二进制路径后，会比对远端 manifest / sidecar 并在后台静默重下覆盖 `~/.gemini/bin/agy`。补丁器在 `acquire()` 头部注入条件守卫：只要目标二进制与其同目录 `.agybak` 备份同时存在，立即提前返回本地路径，从而使补丁在后台更新周期中持久生效。

### 3.4 关键业务函数符号清单（Windows x64 `1.5.22` Go `pclntab`）

| `text_rel` | 文件偏移 | 函数大小 | 函数全名（省略前缀 `google3/third_party/jetski/`） | 所属链路与职责 |
| --- | --- | ---: | --- | --- |
| `0x2e38800` | `0x2e38e00` | `0x200` | `cli/backend/backend.(*ServerBackend).handleAuthResult` | 链路 A：CLI 认证结果处理入口，拉起异步校验闭包 |
| `0x2e42500` | `0x2e42b00` | `0x7c0` | `cli/backend/backend.(*ServerBackend).handleAuthResult.func1` | **链路 A 外层门控所在函数**（含 `CLI_GATE_X64_RCX` / `CLI_GATE_ARM64_W2`） |
| `0x2e399e0` | `0x2e39fe0` | `0x2e0` | `cli/backend/backend.validateEligibilityWithRetry` | 链路 A：带退避重试的账号资格校验包装器 |
| `0x2e39cc0` | `0x2e3a2c0` | `0x1a0` | `cli/backend/backend.isTransientEligibilityErr` | 链路 A：`1.5.21+` 新增瞬态网络错误过滤（引起外层 `RCX` 寄存器变化） |
| `0x2e39800` | `0x2e39e00` | `0x1e0` | `cli/backend/backend.(*ServerBackend).ValidateAndOnboardAccount` | 链路 A：桥接调用 `authclient.ValidateAndOnboardAccount` |
| `0x2e00600` | `0x2e00c00` | `0x1c0` | `cli/backend/backend.IneligibilityFromResult` | **链路 A 内层门控所在函数**（含 `CLI_GATE_X64` / `ARM64_W4` / `ARM64_W8`） |
| `0x2e003e0` | `0x2e009e0` | `0x220` | `cli/backend/backend.(*AuthStatus).EligibilityError` | **链路 A 出口门控所在函数**（含 `CLI_GATE_ELIG_ERR_X64` / `ARM64`） |
| `0x3e96a80` | `0x3e97080` | `0x240` | `cli/store/store.(*Manager).waitForEligibility` | 链路 A 下游消费点 1：会话初始化等待 |
| `0x3ed0aa0` | `0x3ed10a0` | `0x5120` | `cli/store/store.(*Manager).userInputLoop` | 链路 A 下游消费点 2：交互式 TUI 主循环 |
| `0x3f3bcc0` | `0x3f3c2c0` | `0x3c0` | `cli/store/store.(*Manager).initAuth.func1` | 链路 A 下游消费点 3：启动认证状态初始化 |
| `0x42c7780` | `0x42c7d80` | `0x300` | `cli/printmode/printmode.waitForEligibility` | 链路 A 下游消费点 4：`agy -p` 单次打印模式等待 |
| `0x42e46c0` | `0x42e4cc0` | `0x160` | `cli/entrypoints/entrypoints.classifyModels` | 链路 A 下游消费点 5：模型可用性分级 |
| `0x3a6f440` | `0x3a6fa40` | `0x1c0` | `language_server/language_server.(*Server).GetAuthStatus` | 链路 B：内嵌 ConnectRPC `GetAuthStatus` 入口 |
| `0x2656340` | `0x2656940` | `0x180` | `language_server/auth_client/authclient.(*PersonalAuthValidator).Validate` | **链路 B 门控所在函数**（含 `CLI_EMBEDDED_AUTH_GATE` / `MANAGER_GATE`） |
| `0x2656c80` | `0x2657280` | `0x640` | `language_server/auth_client/authclient.ValidateAndOnboardAccount` | 双链路共用：调用 `fetchLoadCodeAssistResponse` (`0x25ca340`) 与 `OnboardUser` |

---

## 4. Patcher v1.4.0 多门控精确映射与工程机制

### 4.1 全部子门控定义与机器码字节变换

所有 CLI 门控集中定义于 [source/patcher/agy/patcher.py](../source/patcher/agy/patcher.py#L185-L355)，捆绑后端组合修补定义于 [source/patcher/ide/backend.py](../source/patcher/ide/backend.py#L26-L54)。每一处修补均严格保持**等长字节覆写**，不改变文件总大小或任何节段偏移：

| 门控常量 | 架构与适用版本 | 命中函数 | 原版核心字节与语义 | 补丁字节 (`fix`) 与语义 |
| --- | --- | --- | --- | --- |
| `CLI_GATE_X64` | x64（全版本） | `IneligibilityFromResult` | `80 78 08 00` (`cmp byte [rax+8], 0`；后跟 `jne eligible`) | `48 85 c0 90` (`test rax, rax; nop`，因 `rax != 0` 恒保持 `ZF=0`，必跳 `eligible`) |
| `CLI_GATE_X64_RCX` | x64（`1.5.21+`） | `handleAuthResult.func1` | `80 79 08 00` (`cmp byte [rcx+8], 0`；后跟 `jne eligible; mov rax, rcx`) | `48 85 c9 90` (`test rcx, rcx; nop`，因 `rcx != 0` 恒保持 `ZF=0`，外层直入 `eligible`) |
| `CLI_GATE_ELIG_ERR_X64` | x64（`1.5.x+`） | `(*AuthStatus).EligibilityError` | `49 3b 66 10 0f`（Go 栈检查序言 `cmp rsp, [r14+0x10]; jbe ...`） | `31 c0 31 db c3` (`xor eax, eax; xor ebx, ebx; ret`，Go amd64 `ABIInternal` 返回 `nil`) |
| `CLI_GATE_ARM64` | arm64（`< 1.2.7` 旧版） | 早期单函数检查 | `01 20 40 39` (`ldrb w1, [x0, #8]`；后跟 `tbnz w1, #0, eligible`) | `21 00 80 52` (`mov w1, #1`，令 `tbnz` 恒成立) |
| `CLI_GATE_ARM64_W2` | arm64（`1.2.7+`） | `handleAuthResult.func1` | `02 20 40 39` (`ldrb w2, [x0, #8]`；后跟 `tbnz w2, #0, eligible`) | `22 00 80 52` (`mov w2, #1`，外层主检查恒跳 `eligible`) |
| `CLI_GATE_ARM64_W4` | arm64（`1.2.7–1.5.21`） | `IneligibilityFromResult` | `04 20 40 39` (`ldrb w4, [x0, #8]`；配对 `ldp x4, x5, [x0, #0x48]`) | `24 00 80 52` (`mov w4, #1`) |
| `CLI_GATE_ARM64_W8` | arm64（`1.5.22+`） | `IneligibilityFromResult` | `08 20 40 39` (`ldrb w8, [x0, #8]`；配对 `ldp x8, x9, [x0, #0x48]`) | `28 00 80 52` (`mov w8, #1`) |
| `CLI_GATE_ELIG_ERR_ARM64` | arm64（`1.5.x+`） | `(*AuthStatus).EligibilityError` | `90 0b 40 f9 ff 63 30 eb ...`（Go arm64 栈检查序言 `ldr x16, [x28, #0x10]; cmp sp, x16`） | `e0 03 1f aa e1 03 1f aa c0 03 5f d6` (`mov x0, xzr; mov x1, xzr; ret`，返回 `nil`) |
| `CLI_EMBEDDED_AUTH_X64` | x64（含内嵌服务构建） | `(*PersonalAuthValidator).Validate` | `80 78 08 00 74 .` (`cmp byte [rax+8], 0; je short`) | `c6 40 08 01 90 90` (`mov byte [rax+8], 1; nop; nop`) |
| `CLI_EMBEDDED_AUTH_ARM64` | arm64（含内嵌服务构建） | `(*PersonalAuthValidator).Validate` | `03 20 40 39` + `tbz w3, #0` (`ldrb w3, [x0, #8]; tbz w3, #0, skip`) | `23 00 80 52 03 20 00 39` (`mov w3, #1; strb w3, [x0, #8]`) |

### 4.2 `1.5.21` / `1.5.22` 跨平台实测写入偏移对照表

> 下表所列十六进制地址均为实际写入字节的文件偏移（`match.start() + gate.offset`），仅作版本基线备查；补丁引擎运行时完全通过字节签名动态定位。

| 构建目标与版本 | 外层闭包门控 (`RCX` / `W2`) | 内层辅助门控 (`RAX` / `W8`) | 出口汇聚门控 (`EligibilityError`) | 内嵌服务门控 (`PersonalAuthValidator`) |
| --- | --- | --- | --- | --- |
| `windows_x64` (`1.5.21`) | `0x02de0b32` | `0x02d9ea69` | `0x02d9e820` | `0x0262ca4a` |
| `windows_x64` (`1.5.22`) | `0x02e42cd2` | `0x02e00c29` | `0x02e009e0` | `0x02656a14` |
| `linux_x64` glibc (`1.5.22`) | `0x0a505012` | `0x0a4c2f69` | `0x0a4c2d20` | `0x09d257d4` |
| `linux_x64_musl` (`1.5.22`) | `0x0a862fd2` | `0x0a820f29` | `0x0a820ce0` | 唯一命中（同架构签名） |
| `mac_x64` (`1.5.22`) | `0x02c550f2` | `0x02c13049` | `0x02c12e00` | `0x0247be74` |
| `mac_arm64` (`1.5.22`) | 唯一命中 (`W2`) | 唯一命中 (`W8`) | `0x0264f910` | `0x01fefccc` |
| `windows_arm64` (`1.5.22`) | 唯一命中 (`W2`) | 唯一命中 (`W8`) | `0x02855bd0` | `0x021e2b8c` |
| `linux_arm64` glibc / musl (`1.5.22`) | 唯一命中 (`W2`) | 唯一命中 (`W8`) | 唯一命中 (`ARM64`) | 唯一命中（同架构签名） |

### 4.3 250 MB+ 二进制极速扫描机制

早期 ARM64 正则签名因以通配字节开头（如 `...\xb5` 或字符类 `[\x00\x20...]`），导致 Python `re` 引擎无法启用字面量前缀加速，在 250 MB+ 二进制上逐字节回溯耗时近 40 秒/包。v1.4.0 在 [source/patcher/agy/patcher.py](../source/patcher/agy/patcher.py#L41-L84) 引入两级零误报加速：

1. **文件头架构预筛（`_detect_binary_arch`）**：解析 PE `Machine`（`0x8664` / `0xAA64`）、ELF `e_machine`（`62` / `183`）与 Mach-O `cputype`（`0x01000007` / `0x0100000C`），直接跳过异构子门控；若输入为无文件头的单元测试缓冲区则返回 `None` 回退全量匹配。
2. **C 级锚点预筛 + 定点正则校验（`_find_anchored`）**：利用每个门控在固定相对偏移 `offset` 处的 4–8 字节确定性指令（`sig_anchor` 与修补后的 `fix`），先调用底层 `bytes.find` 定位候选点，再对 `cand = idx - offset` 执行 `O(1)` 的 `regex.match(data, cand)`。实测单包完整校验耗时缩短至 **`~1.8s`**，全量 8 个官方发布包端到端回归测试仅需 **`~46s`**。

### 4.4 状态机与 `.agybak` 原版备份保护矩阵

`get_status()`（[source/patcher/agy/patcher.py](../source/patcher/agy/patcher.py#L400-L427)）综合评估必选 `CLI_GATE` 的全部同架构命中项及可选 `CLI_EMBEDDED_AUTH_GATE`：

| 已命中的必选与可选子门控状态 | `get_status()` 返回 | 主菜单显示 | `_make_backup()` 行为 (`refresh_allowed`) |
| --- | --- | --- | --- |
| 全部为 `unpatched` | `unpatched` | `not patched` | `True`（若二进制已随官方更新变化则刷新 `.agybak`） |
| 部分 `patched` + 部分 `unpatched`（如旧版仅修补了单门控） | `partial` | `partially patched (run PATCH -> 3 to complete)` | **`False`（严禁覆盖已有的纯净原版 `.agybak`）** |
| 全部为 `patched` | `patched` | `already patched` | **`False`（强制重打补丁时优先以纯净 `.agybak` 为基底重算）** |
| 必选 `CLI_GATE` 无任何子签名命中 | `unknown` | `unsupported build (signature not found)` | 拒绝写入并触发版本检查提示 |

---

## 5. 后续新版本（1.5.23+）升级时的标准排查流程

当 `antigravity-cli` 发布新版本导致某个门控漏检或报 `signature not found` 时，按以下步骤在只读模式下快速定位并回归（详见 [test-agy/AGENTS.md](../test-agy/AGENTS.md)）：

1. **运行官方全平台发布包回归测试**：
   ```bash
   AGY_TEST_CACHE=/tmp/agy-cache python -m unittest discover -s test-agy -v
   ```
   `test-agy/test_cli_releases.py` 会自动拉取最新 Release 的全部 8 个平台包，逐包验证未修补识别、多门控写入、体积不变性与精确字节还原。
2. **解析 Go `pclntab` 定位目标函数**：
   搜索小端魔数 `\xf1\xff\xff\xff\x00\x00\x01\x08`，直接读取第 3.4 节列出的 4 个核心门控函数（`handleAuthResult.func1`、`IneligibilityFromResult`、`(*AuthStatus).EligibilityError`、`(*PersonalAuthValidator).Validate`）的精确起止文件偏移，无需依赖 DWARF 调试符号。
3. **核对寄存器分配与跳转极性**：
   - 检查读取 `AuthResult.HasValidAuth`（偏移 `+0x08`）所使用的暂存寄存器是否随 Go 编译器升级发生漂移（如 x64 的 `rax`/`rcx`，ARM64 的 `w1`/`w2`/`w4`/`w8`）；
   - 严格区分 ARM64 的 `tbz`（比特为 `0` 跳转，如 `PersonalAuthValidator`）与 `tbnz`（比特为 `1` 跳转，如 `cli/backend`）；
   - 检查 `(*AuthStatus).EligibilityError` 的栈检查序言与结构体 `Err` 字段偏移（当前 `+0x30`）。
4. **提取唯一签名与 `sig_anchor`**：
   仅对分支偏移等可变字节放宽通配，确保新 `Gate` 在对应架构构建包中精确命中 `1` 次、异构构建包中命中 `0` 次，随后运行 `tests/` 与 `test-agy/` 全量验证。

---

## 6. 范围与边界提醒

- **服务端策略限制不变**：所有本地门控补丁仅解除客户端自身的资格拦截界面与错误阻塞；若 `cloudcode-pa.googleapis.com` 服务端根据出口 IP 地区返回 `HTTP 400 User location is not supported` 或因账号缺少许可返回 `HTTP 403`，仍需切换受支持地区的网络出口或有效账号。
- **Windows PE Authenticode 数字签名失效说明**：与未签名的 **Antigravity APP** Windows 版 `language_server.exe` 不同，官方 Windows 版 `agy.exe` 附带 `CN=Google LLC` 的 Authenticode 签名（`IMAGE_DIRECTORY_ENTRY_SECURITY`）。修改任意字节均会使原有 PE 数字签名失效；补丁器（[`_has_pe_authenticode()`](../source/patcher/agy/patcher.py#L86-L106)）会自动检测并在完成后输出提示。若运行环境启用了强制校验签名的 Windows Smart App Control 或企业 AppLocker 策略，可通过 **RESTORE → `7`** 从 `.agybak` 无损还原。
- **独立 CLI 与 IDE / VS Code 捆绑后端路径独立**：系统中独立安装的 `agy`（如 `%LOCALAPPDATA%\agy\bin\agy.exe` 或 `/usr/local/bin/agy`）与 **Antigravity IDE 2.9+** / **VS Code 扩展** 管理的 `~/.gemini/bin/agy` 互不共用文件；升级后请按实际使用的客户端分别执行对应菜单项（`1`、`3` 或 `4`）。

---

## 7. 新版本适配记录：1.5.31（2026-12-15）

> **采样日期**：2026-12-15  
> **目标样本**：Windows x64 `agy.exe` `1.5.31`（本机 `%LOCALAPPDATA%\agy\bin\agy.exe`，`agy --version` 输出 `1.5.31`；上一版 `1.5.22` 被自动更新重命名为 `agy.exe.1797336173288725600.old`）  
> **对应 Patcher 基线**：本仓库 `patcher-core`（新增 `cli_orch_*_x64_v1531` 门控与版本组容错）

### 7.1 版本与二进制布局（PE64，1.5.31）

| 项 | 值 |
| --- | --- |
| 文件大小 | 308,200,680 B（1.5.22 为 250,377,928 B，+57,822,752 B） |
| Go 工具链 | `go1.28-20261211-RC00 cl/1042562424 +8b66a5f510 X:boringcrypto,nogolistexportnewformat,noruntimecgopurego` |
| Authenticode | `CN=Google LLC`（`SecurityDir` 非空，`had_authenticode=true`） |
| `pclntab` 偏移 | **`0x06c3f280`**（magic `0xfffffff1`） |
| `pclntab` 头部 | `nfunc = 279,347`，`nfiles = 7,886`，`funcnameOffset = 0x48`，`cuOffset = 0x2722c80`，`filetabOffset = 0x27da9b0`，`pctabOffset = 0x2853f70`，`pclnOffset = 0x3693158` |
| 地址换算 | `.text` 起始 `raw 0x600 / VA 0x140001000`：`file = 0x600 + entryoff`，`VA = 0x140001000 + entryoff = file + 0x140000a00` |

关键节：

| 节名 | 文件偏移范围 (`raw`) | 原始大小 | RVA | VA |
| --- | --- | ---: | --- | --- |
| `.text` | `0x00000600 .. 0x057ee600` | `0x057ee000` | `0x00001000` | `0x140001000` |
| `.rdata` | `0x057ee600 .. 0x0f7b7c00` | `0x09fc9600` | `0x057ef000` | `0x1457ef000` |
| `.data` | `0x0f7b7c00 .. 0x10c9e000` | `0x014e6400` | `0x0f7b9000` | `0x14f7b9000` |
| `.pdata` | `0x10c9e000 .. 0x1114be00` | `0x004ade00` | `0x10f7b000` | `0x150f7b000` |
| `protodes` | `0x11152400 .. 0x1115da00` | `0x0000b600` | `0x11435000` | `0x151435000` |
| `.reloc` | `0x1115da00 .. 0x113e6c00` | `0x00289200` | `0x11441000` | `0x151441000` |

### 7.2 关键业务函数（1.5.31，file 偏移）

| 函数全名（省略 `google3/third_party/jetski/` 前缀） | file 范围 | 大小 |
| --- | --- | ---: |
| `cli/backend/backend.(*ServerBackend).handleAuthResult.func1` | `0x3d5bfe0 .. 0x3d5c780` | 1,952 B |
| `cli/backend/backend.IneligibilityFromResult` | `0x3cd9920 .. 0x3cd9b40` | 544 B |
| `cli/backend/backend.(*AuthStatus).EligibilityError` | `0x3cd9560 .. 0x3cd9920` | 960 B |
| `cli/backend/backend.isTransientEligibilityErr` | `0x3d40420 .. 0x3d405c0` | 416 B |
| `cli/store/store.newOrchestratorRole` | `0x4d799a0 .. 0x4d7a920` | 3,968 B |
| `cli/store/store.parseOrchestratorRoles` | `0x4d79720 .. 0x4d79860` | 320 B |
| `cli/entrypoints/entrypoints.classifyModels` | `0x526c3c0 .. 0x526c540` | 384 B |
| `language_server/auth_client/authclient.(*PersonalAuthValidator).Validate` | `0x32f7ba0 .. 0x32f7de0` | 576 B |

### 7.3 资格门控适配（1.5.31）

| 门控 | 匹配 file | 写入 file | 1.5.31 状态与说明 |
| --- | --- | --- | --- |
| `cli_x64_padded` | `0x3cd994f` | `0x3cd9958`（offset 9） | **签名不变**：`48 85 c0 0f 84 bb 01 00 00 80 78 08 00 0f 1f 40 00 0f 85 ad 01 00 00 48 8b 48 50` → 写 `48 85 c0 90` |
| `cli_x64_rcx` | `0x3d5c1ab` | `0x3d5c1b4`（offset 9） | **签名不变**：`48 85 c9 0f 84 d0 01 00 00 80 79 08 00 0f 85 c6 01 00 00 48 89 c8` → 写 `48 85 c9 90` |
| `cli_elig_err_x64` | `0x3cd9560` | `0x3cd9560`（offset 0） | **栈帧变化**：`sub rsp, 0x68` → `sub rsp, 0x78`；签名两处 `\x48\x83\xec\x68` 放宽为 `\x48\x83\xec.`；fix 不变 `31 c0 31 db c3` |
| `cli_embedded_auth_x64` | `0x32f7c81` | `0x32f7c81` | **与 APP 2.41.1 相同**：`80 78 08 00 74 47 48 8b 94 24 88 00 00 00 48 89 50 60` → 写 `c6 40 08 01 90 90` |

`(*AuthStatus).EligibilityError` 1.5.31 入口字节（`0x3cd9560`）：
```
49 3b 66 10 0f 86 82 03 00 00 55 48 89 e5 48 83 ec 78 48 85 c0 0f 84 6b 03 00 00 48 8b 48 30 90 48 85 c9 0f 84 5d 03 00 00
cmp rsp, [r14+0x10] ; jbe ... ; push rbp ; mov rbp, rsp ; sub rsp, 0x78 ; test rax, rax ; je ... ; mov rcx, [rax+0x30] ; nop ; test rcx, rcx ; je ...
```
> 仅栈帧大小变化；结构体 `Err` 字段仍位于 `[rax+0x30]`，入口覆写 `31 c0 31 db c3`（返回 `nil` error）继续有效。

### 7.4 Orchestrator 门控迁移：`store.newOrchestratorRole`（1.5.31）

- 函数帧：`leaq -0x210(%rsp), %r12; cmpq 0x10(%r14), %r12; jbe ...; push rbp; mov rbp, rsp; sub rsp, 0x288`（1.5.22 为 `sub rsp, 0x2a0`）。
- 外层角色循环：`0x144d7a412` `mov rdx, rbx; xor edi, edi; jmp +7`；循环尾 `0x144d7a419` `add rbx, 0x10; inc rdi`，`0x144d7a420` `cmp rdi, rcx; jle 0x144d7aa78`（`AT&T: cmpq %rdi, %rcx` 即 `rcx - rdi`，`rcx <= rdi` 退出）。
- 循环下标 `rdi` 保存在 **`[rsp+0x178]`**（`0x144d7a429: mov [rsp+0x178], rdi`），即 `[rbp-0x110]`（`rbp = rsp + 0x288`）；1.5.22 对应槽位为 `[rsp+0xe0]`（`[rbp-0x1c0]`）。

| 门控 | 匹配 file | 写入 file（offset） | 原版字节 → 补丁字节 |
| --- | --- | --- | --- |
| `cli_orch_head_x64_v1531` | `0x4d79a12` | `0x4d79a19`（7） | `48 83 c3 10` → `6a 02 59 90`（`push 2; pop rcx; nop`，令 `rcx=2` 仅保留 2 趟角色循环） |
| `cli_orch_seen_x64_v1531` | `0x4d79b42` | `0x4d79b53`（17） | `0f 85 c0 fe ff ff` → `0f 1f 44 00 00 90`（nop 掉 `jne 0x144d7a419` 去重回跳） |
| `cli_orch_cmp_x64_v1531` | `0x4d79da3` | `0x4d79dc5`（34） | `84 c0 0f 84 95 fd ff ff` → `3a 85 f0 fe ff ff 74 a6`（`cmp al, [rbp-0x110]; je 0x144d7a773`） |
| `orchestrator role filter off (embedded UI)` | — | `0x104b75e1` | 内嵌 ZIP `main.js` 原地等长重压缩，`ROLE_FILTER_RE` 正则未变 |

`cli_orch_cmp_x64_v1531` 语义说明：
- 补丁点位于 `test al, al; je 0x144d7a562`（`0x144d7a7c5`，分支为“不匹配 → 继续内层循环”）。
- 补丁后 `cmp al, byte [rbp-0x110]` 即比较 `al` 与循环下标 `i`（存于 `[rsp+0x178]`）：
  - `i = 0`：`al == 0` 时 `je` 跳到 `0x144d7a773`（该处为 `0f 84 e9 fd ff ff` = `je 0x144d7a562`，ZF 仍为 1 → 继续循环），`al != 0` 落入追加分支——与原逻辑一致（保留匹配项）；
  - `i = 1`：`al == 1` 时跳过，`al == 0` 时落入追加分支——**取补集**，将隐藏模型补进第 2 个分区。
- 1.5.22 旧门控（offset 33、`cmp al, [rbp-0x1c0]`、`je` 目标 `0x143ef2e07`）与新门控的差异仅在栈槽、`nop` 填充（旧 `0f 1f 44 00 00` 5 字节 / 新 `90` 1 字节，导致 `jmp` 位移 `eb 10`→`eb 11`、`cmp` offset 33→34）及跳转目标偏移。

### 7.5 工程调整（`patcher-core`）

- `crates/patcher-core/src/gates.rs`：
  - `cli_elig_err_x64` 的 sig 与 patched 模式栈帧字节由 `\x68` 放宽为 `.`；
  - 新增 `cli_orch_head_x64_v1531` / `cli_orch_seen_x64_v1531` / `cli_orch_cmp_x64_v1531` 与 `ORCH_X64_V1531_GROUP`（旧 1.5.22 x64 组与 ARM64 组保留）。
  - 新门控 `sig_anchor` 必须位于 `self.offset` 处：`head` 用 `48 83 c3 10 48 ff c7 48 39 f9`（offset 7），`seen` 用 `0f 85`（offset 17），`cmp` 用 `84 c0 0f 84`（offset 34）。
- `crates/patcher-core/src/scan.rs`：`resolve_multi_all` 对 `AtomicGroup` 的 `UnsupportedFormat`（部分命中）改为记录后继续探测其他组，全部组均不匹配时再返回原错误。
  - 原因：新旧 `seen` 门控的补丁字节完全相同（均为 `0f 1f 44 00 00 90`），旧 1.5.22 组在 1.5.31 已打补丁二进制上会 1/3 命中；若直接返回 `UnsupportedFormat`，`agy_orchestrator_state` 会误判为 `unknown`。
  - 1.5.22 未打补丁 / 已打补丁、1.5.31 未打补丁 / 已打补丁四种组合下，旧组与新组分别完整解析，互不干扰。
- `crates/patcher-core/src/lib.rs`：新增 `cli_x64_v1531_orchestrator_gates_roundtrip` 合成样本回归测试。

### 7.6 实机打补丁与验证（2026-12-15）

```text
> ag-patcher patch --target cli
[OK] patch Antigravity CLI (agy) (C:\Users\Administrator\AppData\Local\agy\bin\agy.exe) -> changed=true, applied=[
  "eligibility screen off (x64, padded helper) @ 0x3cd9958",
  "eligibility screen off (x64, rcx) @ 0x3d5c1b4",
  "eligibility error nil (x64) @ 0x3cd9560",
  "embedded server hasValidAuth=true (x64) @ 0x32f7c81"]

> ag-patcher orchestrator --target cli
[OK] orchestrator Antigravity CLI (agy) (...) -> changed=true, applied=[
  "orchestrator role loop 2-pass (x64, 1.5.31+) @ 0x4d79a19",
  "orchestrator role dedup bypass (x64, 1.5.31+) @ 0x4d79b53",
  "orchestrator role partition filter (x64, 1.5.31+) @ 0x4d79dc5",
  "orchestrator role filter off (embedded UI) @ 0x104b75e1"]
```

- 备份：`%LOCALAPPDATA%\agy\bin\agy.exe.agybak`（308,200,680 B，原版）。
- 校验：文件大小不变；`agy --version` 仍正常输出 `1.5.31`；`ag-patcher status --target cli` → `eligibility_state: patched`、`orchestrator_state: patched`、`backup_exists: true`。
- 说明：`orchestrator` 门控（`newOrchestratorRole` 所在 `cli/store`）在 1.5.31 中由 1.5.22 的 3,072 B 增至 3,968 B，新增了 `parseOrchestratorRoles` 等辅助函数；若后续版本再次变更栈槽或 `nop` 长度，应按第 5 节流程重新核对 `offset`、`fix` 与 `je` 目标后新增版本组。

### 7.7 1.6.0 适配（2026-12-18）

> **采样日期**：2026-12-18  
> **目标样本**：自动更新后的 Windows x64 `agy.exe` `1.6.0`（322,088,240 B，`%LOCALAPPDATA%\agy\bin\agy.exe`，`agy --version` 输出 `1.6.0`；1.5.31 被重命名为 `agy.exe.1797558724184487500.old`）

**版本与布局**
- Go 工具链不变：`go1.28-20261211-RC00 cl/1042562424 +8b66a5f510`，仍带 `CN=Google LLC` Authenticode 签名。
- `pclntab` 偏移 **`0x0726d080`**：`nfunc = 291,406`，`nfiles = 8,046`，`funcnameOffset = 0x48`，`cuOffset = 0x28e7640`，`filetabOffset = 0x29a49e0`，`pctabOffset = 0x2a205d8`，`pclnOffset = 0x398d7a0`。
- 关键节：`.text` `raw 0x600 / RS 0x05dd5200`，`.rdata` `raw 0x05dd5800 / RS 0x0a684600`，`.data` `raw 0x10459e00 / RS 0x01537000`，`.pdata` `raw 0x11990e00 / RS 0x004e6000`，`protodes` `raw 0x11e7d400`，`.reloc` `raw 0x11e88a00`。

**关键函数（file 偏移）**

| 函数全名（省略 `google3/third_party/jetski/` 前缀） | file 范围 | 大小 |
| --- | --- | ---: |
| `cli/backend/backend.(*ServerBackend).handleAuthResult.func1` | `0x3f7dc40 .. 0x3f7e300` | 1,728 B |
| `cli/backend/backend.IneligibilityFromResult` | `0x3f12940 .. 0x3f12b60` | 544 B |
| `cli/backend/backend.(*AuthStatus).EligibilityError` | `0x3f12580 .. 0x3f12940` | 960 B |
| `cli/backend/backend.isTransientEligibilityErr` | `0x3f605a0 .. 0x3f60740` | 416 B |
| `cli/store/store.newOrchestratorRole` | `0x5293a40 .. 0x52949e0` | 4,000 B |
| `cli/store/store.parseOrchestratorRoles` | `0x52937c0 .. 0x5293900` | 320 B |
| `language_server/auth_client/authclient.(*PersonalAuthValidator).Validate` | `0x34bb2a0 .. 0x34bb4e0` | 576 B |

**资格门控（全部沿用现有签名，仅偏移变化）**

| 门控 | 匹配 file | 写入 file（offset） | 说明 |
| --- | --- | --- | --- |
| `cli_x64_padded` | `0x3f1296f` | `0x3f12978`（9） | 字节结构与 1.5.31 相同（`48 85 c0 0f 84 bb 01 00 00 80 78 08 00 0f 1f 40 00 0f 85 ad 01 00 00 48 8b 48 50`） |
| `cli_x64_rcx` | `0x3f7de0b` | `0x3f7de14`（9） | `48 85 c9 0f 84 d0 01 00 00 80 79 08 00 0f 85 c6 01 00 00 48 89 c8` |
| `cli_elig_err_x64` | `0x3f12580` | `0x3f12580`（0） | 栈帧仍为 `sub rsp, 0x78`（`48 83 ec 78`），签名继续命中 |
| `cli_embedded_auth_x64` | `0x34bb381` | `0x34bb381` | 仍为 `80 78 08 00 74 47 48 8b 94 24 88 00 00 00 48 89 50 60` |

**Orchestrator 门控（`store.newOrchestratorRole`，帧 `0x2a0`）**

- 函数帧由 1.5.31 的 `sub rsp, 0x288` 变为 **`sub rsp, 0x2a0`**（`48 81 ec a0 02 00 00`）；循环下标 `rdi` 存于 **`[rsp+0x188]`**（`0x1452944c9: movq %rdi, 0x188(%rsp)`，即 `[rbp-0x118]`）。
- `cli_orch_head_x64_v1531`（匹配 `0x5293ab2`，写 `0x5293ab9`）与 `cli_orch_seen_x64_v1531`（匹配 `0x5293be2`，写 `0x5293bf3`）**字节与 1.5.31 完全一致**，继续命中；`head` 的 `sig` 已通配 `[rsp+disp32]`，补丁 `6a 02 59 90` 与栈槽无关。
- **`cli_orch_cmp_x64_v160`（新增）**：

| 项 | 值 |
| --- | --- |
| 匹配 file / 写入 file（offset） | `0x5293e43` / `0x5293e65`（34） |
| 原版字节（关键片段） | `48 8b 94 24 80 01 00 00 ... 48 8b 9c 24 70 02 00 00 90 e8 3b 95 d7 fa 84 c0 0f 84 95 fd ff ff 48 8b 8c 24 c0 02 00 00` |
| 补丁字节（8 B） | `3a 85 e8 fe ff ff 74 a6`（`cmp al, [rbp-0x118]; je 0x145294813`） |
| 语义 | 比较 `al` 与循环下标 `i`（`[rsp+0x188]`）：`i=0` 保留匹配项；`i=1` 取补集。`je` 目标 `0x145294813` 为既有的 `0f 84 e9 fd ff ff`（`je 0x145294602`），ZF=1 时继续内层循环 |

- 1.5.31 与 1.6.0 的 `cmp` 门控差异仅在栈槽（`0x170/0x250/0x2a8` + `[rbp-0x110]` → `0x180/0x270/0x2c0` + `[rbp-0x118]`）；两者 `jmp`/`nop` 几何相同，`je` 相对位移同为 `0xa6`。
- 由于旧 `cli_orch_cmp_x64_v1531` 原先把栈偏移写成通配，会同时匹配 1.6.0 并写入错误的 `[rbp-0x110]`，本次将其 `sig`/`patched` 收紧为 1.5.31 精确栈槽（`70 01`/`50 02`/`a8 02`），并新增 `ORCH_X64_V160_GROUP`（`head_v1531` + `seen_v1531` + `cmp_v160`）。`resolve_multi_all` 的版本组部分命中容错保证 1.5.31 / 1.6.0 四种状态各自只由对应版本组完整解析。
- 内嵌 UI ZIP 的 `orchestrator role filter off` 仍由原正则处理（写入 `0x111776a2`）。

**实机结果（2026-12-18）**

```text
> ag-patcher patch --target cli
applied=["eligibility screen off (x64, padded helper) @ 0x3f12978",
         "eligibility screen off (x64, rcx) @ 0x3f7de14",
         "eligibility error nil (x64) @ 0x3f12580",
         "embedded server hasValidAuth=true (x64) @ 0x34bb381"]

> ag-patcher orchestrator --target cli
applied=["orchestrator role loop 2-pass (x64, 1.5.31+) @ 0x5293ab9",
         "orchestrator role dedup bypass (x64, 1.5.31+) @ 0x5293bf3",
         "orchestrator role partition filter (x64, 1.6.0+) @ 0x5293e65",
         "orchestrator role filter off (embedded UI) @ 0x111776a2"]
```

- 过期备份（1.5.31 的 308,200,680 B）在补丁时自动刷新为 1.6.0 原版（322,088,240 B）；`agy --version` 仍输出 `1.6.0`；`ag-patcher status --target cli` → `patched / patched`；`agdeck patch status` → `cli patched patched`。
- 回归：`cargo test -p patcher-core` 13 项全过（新增 `cli_x64_v160_orchestrator_gates_roundtrip`）。

### 7.8 1.6.1 复验（2026-12-19）

> **采样日期**：2026-12-19  
> **目标样本**：自动更新后的 Windows x64 `agy.exe` `1.6.1`（325,098,784 B，`2026-12-19 14:30`，`agy --version` 输出 `1.6.1`；1.6.0 被重命名为 `agy.exe.1797661813507301500.old`）

**版本与布局**
- Go 工具链不变：`go1.28-20261211-RC00 cl/1042562424 +8b66a5f510`，仍带 `CN=Google LLC` Authenticode 签名；文件体积 +3,010,544 B（322,088,240 → 325,098,784 B）。
- `pclntab` 偏移 **`0x073c7d00`**：`nfunc = 294,186`，`nfiles = 8,104`，`funcnameOffset = 0x48`，`cuOffset = 0x293b120`，`filetabOffset = 0x29f95d8`，`pctabOffset = 0x2a75fc0`，`pclnOffset = 0x3a27d80`。
- 关键节：`.text` `raw 0x600 / RS 0x05f14400`，`.rdata` `raw 0x05f14a00 / RS 0x0a7dce00`，`.data` `raw 0x106f1800 / RS 0x0156da00`，`.pdata` `raw 0x11c5f200 / RS 0x004f2400`，`protodes` `raw 0x12157c00`，`.reloc` `raw 0x12163200`。

**关键函数（file 偏移）**

| 函数全名（省略 `google3/third_party/jetski/` 前缀） | file 范围 | 大小 |
| --- | --- | ---: |
| `cli/backend/backend.(*ServerBackend).handleAuthResult.func1` | `0x4043a40 .. 0x4044100` | 1,728 B |
| `cli/backend/backend.IneligibilityFromResult` | `0x3fd8500 .. 0x3fd8720` | 544 B |
| `cli/backend/backend.(*AuthStatus).EligibilityError` | `0x3fd8140 .. 0x3fd8500` | 960 B |
| `cli/backend/backend.isTransientEligibilityErr` | `0x4026280 .. 0x4026420` | 416 B |
| `cli/store/store.newOrchestratorRole` | `0x53c3500 .. 0x53c44a0` | 4,000 B |
| `language_server/auth_client/authclient.(*PersonalAuthValidator).Validate` | `0x3570760 .. 0x3570b40` | 992 B（1.6.0 为 576 B） |

**资格门控（全部沿用现有签名，仅偏移变化）**

| 门控 | 匹配 file | 写入 file（offset） | 说明 |
| --- | --- | --- | --- |
| `cli_x64_padded` | `0x3fd852f` | `0x3fd8538`（9） | 字节结构与 1.6.0 相同 |
| `cli_x64_rcx` | `0x4043c0b` | `0x4043c14`（9） | 字节结构与 1.6.0 相同 |
| `cli_elig_err_x64` | `0x3fd8140` | `0x3fd8140`（0） | 栈帧仍为 `sub rsp, 0x78` |
| `cli_embedded_auth_x64` | `0x35708a2` | `0x35708a2` | **栈槽漂移**：`80 78 08 00 74 47 48 8b 94 24 98 00 00 00 48 89 50 60`（`[rsp+0x88]` → `[rsp+0x98]`），disp32 通配签名继续命中，fix `c6 40 08 01 90 90` 不变 |

**Orchestrator 门控（`store.newOrchestratorRole`，帧 `0x2a0`）**

- 函数帧仍为 `sub rsp, 0x2a0`，循环下标 `rdi` 仍存于 `[rsp+0x188]`（`[rbp-0x118]`，`0x1453c3f89: movq %rdi, 0x188(%rsp)`）。
- `cli_orch_head_x64_v1531`：匹配 `0x53c3572`，写入 `0x53c3579`（VA `0x1453c3f79`，`addq $0x10,%rbx` → `6a 02 59 90`）。
- `cli_orch_seen_x64_v1531`：匹配 `0x53c36a2`，写入 `0x53c36b3`（`0f 85 c0 fe ff ff` → `0f 1f 44 00 00 90`，回跳目标 `0x1453c3f79`）。
- `cli_orch_cmp_x64_v160`：匹配 `0x53c3903`，写入 `0x53c3925`（offset 34），原版 `84 c0 0f 84 95 fd ff ff` → `3a 85 e8 fe ff ff 74 a6`；`[rbp-0x118]` 仍为循环下标槽，`je` 目标 VA `0x1453c42d3`（`0f 84 e9 fd ff ff` = `je 0x1453c40c2`），与 1.6.0 几何一致，**1.6.0 新增的 v160 门控直接命中，无需新版本组**。
- 内嵌 UI ZIP 的 `orchestrator role filter off` 仍由原正则处理（写入 `0x11437964`）。

**实机结果（2026-12-19）**

```text
> ag-patcher patch --target cli
applied=["eligibility screen off (x64, padded helper) @ 0x3fd8538",
         "eligibility screen off (x64, rcx) @ 0x4043c14",
         "eligibility error nil (x64) @ 0x3fd8140",
         "embedded server hasValidAuth=true (x64) @ 0x35708a2"]

> ag-patcher orchestrator --target cli
applied=["orchestrator role loop 2-pass (x64, 1.5.31+) @ 0x53c3579",
         "orchestrator role dedup bypass (x64, 1.5.31+) @ 0x53c36b3",
         "orchestrator role partition filter (x64, 1.6.0+) @ 0x53c3925",
         "orchestrator role filter off (embedded UI) @ 0x11437964"]
```

- 过期备份（1.6.0 的 322,088,240 B）在补丁时自动刷新为 1.6.1 原版（325,098,784 B）；`agy --version` 仍输出 `1.6.1`；`ag-patcher status --target cli` → `patched / patched`。
- **结论**：1.6.1 仅偏移变化（`embedded_auth` 另有栈槽漂移，已由 disp32 通配覆盖），v0.2.3 的 `patcher-core` 无需改动。
