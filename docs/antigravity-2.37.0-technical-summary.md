# Antigravity APP 2.37.0 技术分析总结（补丁维护与后续开发基线）

> **采样日期**：2026-12-02  
> **目标样本**：Windows x64 `Antigravity APP 2.37.0`（本地实机安装目录 `C:\Users\Administrator\AppData\Local\Programs\antigravity`）  
> **对应 Patcher 基线**：`AvenCores-open-antigravity-patcher` v1.3.9（`HEAD 8d4f941`，已合入上游 PR #12）  
> **分析方式**：纯只读静态分析（PE 节表、Go `pclntab`、`.rdata` Protobuf 描述符、`app.asar` 解包），未修改安装目录或运行中进程。  
> **2026-12-15 更新**：新增 [第 7 节 2.41.1 适配记录](#7-新版本适配记录24112026-12-15)（Gate 1 栈偏移漂移、Gate 2 扩至 25 处、Authenticode 签名状态变化及 `patcher-core` 适配结果）。

---

## 1. 版本与组件基线

| 组件 | 相对路径（安装目录下） | 大小 | 版本 / 构建特征 | Authenticode 签名 | 原始 SHA-256 |
| --- | --- | --- | --- | --- | --- |
| Electron 壳主程序 | `Antigravity.exe` | 246,599,680 B (235.18 MiB) | FileVersion `2.37.0`，ProductVersion `2.37.0.0` | `NotSigned` | — |
| Electron 版本文件 | `version` | 6 B | `44.9.1` | — | — |
| Electron 应用包 | `resources/app.asar` | 6,760,065 B (6.45 MiB) | `package.json` `version: "2.37.0"`，入口 `dist/main.js` | — | — |
| 自动更新配置 | `resources/app-update.yml` | 144 B | `provider: generic`，`antigravity-hub-auto-updater` | — | — |
| Go 核心后端（原版备份） | `resources/bin/language_server.exe.agybak` | 215,160,320 B (205.19 MiB) | PE64 x86-64 (`0x8664`)，Go 1.26，238,144 个函数符号 | `NotSigned` | `777e6d1cce5c93a9802d6dd47d708e330bbe1526cbc0b6a57db2b3cc0bf3023c` |
| Go 核心后端（本机当前） | `resources/bin/language_server.exe` | 215,160,320 B (205.19 MiB) | 仅含 Gate 1 补丁（`partial` 状态） | `NotSigned` | `3cc65eab2ed270daee05c556e7848c56dea9e32d257c63326418f02bf082321f` |

### 1.1 `app.asar` 关键依赖与架构分工

`resources/app.asar` 的 `package.json` 声明的运行时依赖仅 7 项：
- `@bufbuild/protobuf` (`^2.11.0`)、`@connectrpc/connect` (`^2.1.2`)、`@connectrpc/connect-node` (`^2.2.0`)
- `chrome-devtools-mcp` (`^1.12.0`，解包位于 `resources/app.asar.unpacked/node_modules/chrome-devtools-mcp`)
- `electron-log` (`^5.4.3`)、`electron-updater` (`^6.8.9`)、`js-yaml` (`^4.3.2`)

经扫描 `app.asar` 中 `dist/` 下全部 178 个 JS 模块：
- **Electron 主进程不参与账号资格判断**：`dist/` 中不存在 `hasValidAuth`、`ineligible`、`failure_kind` 或 `isGoogleInternal` 判断逻辑。
- **主进程职责**：
  - `dist/languageServer.js`：通过 `path.join(process.resourcesPath, 'bin', isWindows ? 'language_server.exe' : 'language_server')` 定位并拉起后端，支持 `language_server.exe --stamp` 读取构建 CL、监控崩溃重启及本地证书信任。
  - `dist/authBootstrap.js`：向本地后端发起 `POST /auth/mint` 获取单次 UI bootstrap token，供渲染窗口连接 `https://127.0.0.1:<port>`（定义于 `dist/constants.js`）。
  - 与本仓库 [discovery.py](../source/patcher/manager/discovery.py#L97-L218) 的发现逻辑完全兼容：`find_manager_binary()` 命中 `resources/bin/language_server.exe`，`find_asar_relative_to_manager()` 命中 `resources/app.asar` 并准确读取版本 `2.37.0`。

---

## 2. `language_server.exe` 二进制布局（PE64 / Go 1.26）

### 2.1 PE64 节表与地址换算

PE ImageBase 为 `0x140000000`，共 14 个节（关键节如下）：

| 节名 | 文件偏移范围 (`raw`) | 原始大小 (Bytes) | 虚拟地址 (`VA`) | 权限 | 说明 |
| --- | --- | ---: | --- | --- | --- |
| `.text` | `0x00000600 .. 0x03fec600` | 67,026,944 | `0x000140001000` | `XR` | Go 机器码（含认证校验函数） |
| `.rdata` | `0x03fec600 .. 0x0ac88c00` | 113,886,720 | `0x000143fed000` | `R` | 只读字符串池、Go `pclntab`、Protobuf 描述符与 struct tags |
| `.data` | `0x0ac88c00 .. 0x0c90ce00` | 29,901,312 | `0x00014ac8a000` | `RW` | 可写全局数据 |
| `.pdata` | `0x0c90ce00 .. 0x0cb04a00` | 2,063,360 | `0x00014e9b0000` | `R` | x64 异常处理表 |
| `protodes` | `0x0cb0ac00 .. 0x0cb16200` | 46,592 | `0x00014ebb4000` | `R` | 附加 Protobuf 描述符段 |
| `.reloc` | `0x0cb16200 .. 0x0cd31600` | 2,208,768 | `0x00014ebc0000` | `R` | 基址重定位表 |

**地址换算公式（用于后续版本快速对表）**：
- `.text` 段内：`text_rel = file_off - 0x600`，`RVA = text_rel + 0x1000 = file_off + 0xa00`，`VA = 0x140000000 + RVA`。
- `.rdata` 段内：`RVA = 0x3fed000 + (file_off - 0x3fec600) = file_off + 0xa00`，`VA = 0x140000000 + RVA`。
- Go `pclntab` 位于文件偏移 `0x050fdf80`（magic `0xfffffff1`，`nfunc = 238,144`，`nfiles = 6,510`，`funcnameOff = 0x48`，`pclnOff = 0x25b4a88`），其 `entryOff` 基准即为 `.text` 起始地址（`text_rel`）。

---

## 3. 2.37.0 认证与资格校验架构

### 3.1 调用链路

```mermaid
flowchart TD
    UI["Electron 渲染窗口 (https://127.0.0.1:port)"] -->|"ConnectRPC: GetAuthStatus"| Srv["(*Server).GetAuthStatus<br/>text_rel 0x3a68860"]
    Srv --> AC["(*AuthClient).GetAuthStatus<br/>text_rel 0x323b0c0"]
    AC --> Val["validateCurrentAuthWithCause"]
    Val -->|"个人账号"| Personal["(*PersonalAuthValidator).Validate<br/>text_rel 0x324ede0..0x324ef60"]
    Val -.->|"企业账号 (独立路径)"| Ent["(*EnterpriseAuthValidator).Validate<br/>text_rel 0x324ef60..0x324f5c0"]
    Val -.->|"内部账号 (独立路径)"| Int["(*InternalAuthValidator).Validate<br/>text_rel 0x324ec60..0x324ede0"]
    Personal -->|"+0x0c0"| Onboard["ValidateAndOnboardAccount<br/>text_rel 0x324f5c0..0x324fbc0"]
    Onboard -->|"+0x062"| LCA["(*CodeAssistClient).fetchLoadCodeAssistResponse<br/>text_rel 0x2dc9be0"]
    LCA -->|"JSON 响应含 ineligibleTiers"| Onboard
    Onboard -->|"返回 *AuthResult"| Gate1["Gate 1 检查点: +0xca (file 0x324f4aa)<br/>cmp byte [rax+8], 0; je +0x3b"]
    Gate1 -->|"ConnectRPC 响应 AuthResult"| UI
```

### 3.2 关键业务函数符号清单（Go `pclntab`）

| `text_rel` | 文件偏移 | 函数全名 | 作用说明 |
| --- | --- | --- | --- |
| `0x3a68860` | `0x3a68e60` | `.../language_server.(*Server).GetAuthStatus` | gRPC / ConnectRPC `GetAuthStatus` 服务入口 |
| `0x323b0c0` | `0x323b6c0` | `.../authclient.(*AuthClient).GetAuthStatus` | 读取缓存、同步本地 token 并触发校验 |
| `0x324ec60` | `0x324f260` | `.../authclient.(*InternalAuthValidator).Validate` | 内部账号校验器（不经过 Gate 1） |
| `0x324ede0` | `0x324f3e0` | `.../authclient.(*PersonalAuthValidator).Validate` | **个人账号校验器（Gate 1 所在函数，大小 384 B）** |
| `0x324ef60` | `0x324f560` | `.../authclient.(*EnterpriseAuthValidator).Validate` | 企业账号校验器（不经过 Gate 1，大小 1,632 B） |
| `0x324f5c0` | `0x324fbc0` | `.../authclient.ValidateAndOnboardAccount` | 调用 `fetchLoadCodeAssistResponse`、`GetAllowedTiers`、`(*IneligibleTier).GetValidationUrl`、`OnboardUser`、`GetUserStatus` |
| `0x2dc9be0` | `0x2dca1e0` | `.../codeassistclient.(*CodeAssistClient).fetchLoadCodeAssistResponse` | 拉取服务端 `LoadCodeAssistResponse` |

### 3.3 关键 Protobuf 数据模型

1. **`exa.language_server_pb.AuthResult`**（由 `GetAuthStatus` 返回给前端）：
   - `has_valid_auth` (field 1, `bool`, JSON `hasValidAuth`)
   - `ui_message` (`string`, JSON `uiMessage`)
   - `is_gcp_tos` (`bool`, JSON `isGcpTos`)
   - `project_id` (`string`, JSON `projectId`)
   - `location` (`string`, JSON `location`)
   - `oneof failure_details`：
     - `ineligible` (**field 3**, `exa.language_server_pb.IneligibleInfo`, JSON `ineligible`)
     - `verification_required` (`exa.language_server_pb.VerificationRequired`, JSON `verificationRequired`)
     - `tos_violation` (`exa.language_server_pb.TosErrorInfo`, JSON `tosViolation`)
     - `general_error` (`generalError`)
     - `project_required` (`projectRequired`)

2. **`google.internal.cloud.code.v1internal.LoadCodeAssistResponse`**（由 `cloudcode-pa` API 返回给 `language_server`）：
   - `allowed_tiers` / `allowedTiers`
   - `ineligible_tiers` (**field 5**, repeated `IneligibleTier`, JSON `ineligibleTiers` / `ineligible_tiers`)
   - `cloudaicompanion_project`、`project_validation_error`、`gcp_managed`、`manage_subscription_uri` 等

---

## 4. 现有 Patcher v1.3.9 双门控在 2.37.0 上的精确映射

### 4.1 Gate 1：`MANAGER_GATE_X64` (`hasValidAuth=true`)

- **定义位置**：[source/patcher/manager/patcher.py](../source/patcher/manager/patcher.py#L97-L103)
- **命中位置**：`(*PersonalAuthValidator).Validate` 函数内偏移 `+0xca`（文件偏移 `0x324f4aa`，`text_rel 0x324eeaa`，`VA 0x14324feaa`），全文件唯一匹配。
- **字节变换（6 字节等长替换）**：
  - 原版（`.agybak`）：`80 78 08 00 74 3b` → `cmp byte ptr [rax+8], 0; je +0x3b`
  - 补丁后：`c6 40 08 01 90 90` → `mov byte ptr [rax+8], 1; nop; nop`
  - 后继锚点指令（不变）：`48 8b 54 24 70 48 89 50 60`（`mov rdx, [rsp+0x70]; mov [rax+0x60], rdx`）
- **局限说明**：Gate 1 仅在内存中把 `AuthResult.HasValidAuth`（偏移 `+0x08`）写为 `1` 并跳过早退，不会清空已经填充的 `AuthResult.FailureDetails`（`IneligibleInfo`）。这就是 2.35.1+ / 2.37.0 仅打 Gate 1 仍会被 `ineligible` 拦截的根因。

### 4.2 Gate 2：`ineligible -> inexigible` 全量 23 处 `.rdata` 审计

- **定义位置**：[source/patcher/manager/patcher.py](../source/patcher/manager/patcher.py#L125-L127)、[`_apply_client_gate()`](../source/patcher/manager/patcher.py#L220-L229)
- **段分布统计**：2.37.0 原版共命中 **23 处** `b"ineligible"`，**100% 位于 `.rdata` 只读数据段**（`.text` 指令段 0 处）。等长替换（10 B → 10 B）保持 PE 文件大小 `215,160,320` 字节及全部节偏移不变。

#### 按归属分类汇总

| 类别 | 数量 | 编号 | 归属对象 | 替换为 `inexigible` 的真实作用与影响 |
| --- | ---: | --- | --- | --- |
| **A. `AuthResult.ineligible`** | 3 | `#11, #12, #14` | `exa.language_server_pb.AuthResult` 的 Protobuf `name`/`json_name` 及 Go struct tag (`bytes,3,opt,name=ineligible,proto3,oneof`) | **核心生效点（下游）**：ConnectRPC JSON 序列化输出键变为 `"inexigible"`，前端按 `"ineligible"` 匹配不到而忽略该拒绝对象 |
| **B. `LoadCodeAssistResponse.ineligible_tiers`** | 5 | `#09, #10, #15, #16, #17` | `v1internal.LoadCodeAssistResponse` 的 `ineligible_tiers`/`ineligibleTiers` 描述符与 `json:"ineligible_tiers,omitempty"` 标签 | **核心生效点（上游，PR 文档未单列）**：Go 反序列化服务端 JSON `ineligibleTiers` 时因键名不匹配直接丢弃，从源头阻断 `IneligibleInfo` 构造 |
| **C. 独立字符串常量** | 1 | `#01` | Go 字符串池 `"ineligible"` | 日志/状态字符串变为 `"inexigible"`，无破坏性 |
| **D. CCPA 遥测键名** | 3 | `#02, #03, #04` | `ccpa_ineligible_tier_id` / `_reason_code` / `_reason_message` | 遥测字段名改写，无功能影响 |
| **E. `QuotaSummary` 与函数符号名** | 11 | `#05–#08, #13, #18–#23` | `v1main` / `v1internal` 两套 `QuotaSummary` 的 `ineligible_reason`/`ineligibleReason`（10 处）及 `codeassistclient.ineligibleReasonsMatch` 函数名符号（1 处） | **轻微附带影响**：JSON 中的 banked quota reset 不可用原因字段可能被反序列化忽略；函数名符号仅影响 stacktrace，不影响调用 |

#### 全部 23 处精确偏移索引表

| # | 文件偏移 | VA | 节 | 类别 | 原始片段摘要 |
| -: | --- | --- | --- | :-: | --- |
| 01 | `0x0407d7ae` | `0x14407e1ae` | `.rdata` | C | 字符串池常量 `"ineligible"` |
| 02 | `0x0416c3c0` | `0x14416cdc0` | `.rdata` | D | `ccpa_ineligible_tier_id` |
| 03 | `0x041a45f7` | `0x1441a4ff7` | `.rdata` | D | `ccpa_ineligible_reason_code` |
| 04 | `0x041c51e9` | `0x1441c5be9` | `.rdata` | D | `ccpa_ineligible_reason_message` |
| 05 | `0x0438cbcf` | `0x14438d5cf` | `.rdata` | E | `v1main.QuotaSummary` descriptor `ineligible_reason` |
| 06 | `0x0438cc31` | `0x14438d631` | `.rdata` | E | `v1main.QuotaSummary` descriptor `ineligibleReason` |
| 07 | `0x043c7730` | `0x1443c8130` | `.rdata` | E | `v1internal.QuotaSummary` descriptor `ineligible_reason` |
| 08 | `0x043c7799` | `0x1443c8199` | `.rdata` | E | `v1internal.QuotaSummary` descriptor `ineligibleReason` |
| 09 | `0x044afdbd` | `0x1444b07bd` | `.rdata` | B | `LoadCodeAssistResponse` descriptor `ineligible_tiers` |
| 10 | `0x044afe0c` | `0x1444b080c` | `.rdata` | B | `LoadCodeAssistResponse` descriptor `ineligibleTiers` |
| 11 | `0x04955302` | `0x144955d02` | `.rdata` | A | `AuthResult` descriptor `name="ineligible"` |
| 12 | `0x0495533e` | `0x144955d3e` | `.rdata` | A | `AuthResult` descriptor `json_name="ineligible"` |
| 13 | `0x06535c8c` | `0x14653668c` | `.rdata` | E | `pclntab` 函数名 `codeassistclient.ineligibleReasonsMatch` |
| 14 | `0x09eb4dc0` | `0x149eb57c0` | `.rdata` | A | Go struct tag `protobuf:"bytes,3,opt,name=ineligible,proto3,oneof"` |
| 15 | `0x0a0e0874` | `0x14a0e1274` | `.rdata` | B | Go struct tag `name=ineligible_tiers` |
| 16 | `0x0a0e088a` | `0x14a0e128a` | `.rdata` | B | Go struct tag `json=ineligibleTiers` |
| 17 | `0x0a0e08a8` | `0x14a0e12a8` | `.rdata` | B | Go struct tag `json:"ineligible_tiers,omitempty"` |
| 18 | `0x0a5edabf` | `0x14a5ee4bf` | `.rdata` | E | `v1main.QuotaSummary` struct tag `name=ineligible_reason` |
| 19 | `0x0a5edad6` | `0x14a5ee4d6` | `.rdata` | E | `v1main.QuotaSummary` struct tag `json=ineligibleReason` |
| 20 | `0x0a5edb41` | `0x14a5ee541` | `.rdata` | E | `v1main.QuotaSummary` struct tag `json:"ineligible_reason,omitempty"` |
| 21 | `0x0a60ecf2` | `0x14a60f6f2` | `.rdata` | E | `v1internal.QuotaSummary` struct tag `name=ineligible_reason` |
| 22 | `0x0a60ed09` | `0x14a60f709` | `.rdata` | E | `v1internal.QuotaSummary` struct tag `json=ineligibleReason` |
| 23 | `0x0a60ed7b` | `0x14a60f77b` | `.rdata` | E | `v1internal.QuotaSummary` struct tag `json:"ineligible_reason,omitempty"` |

### 4.3 状态机与备份保护核对

当前 `get_status()`（[patcher.py](../source/patcher/manager/patcher.py#L232-L250)）与 `_make_backup()`（[patcher.py](../source/patcher/manager/patcher.py#L257-L292)）的状态组合矩阵：

| Gate 1 (`hasValidAuth`) | Gate 2 (`ineligible`) | `get_status()` 返回 | `refresh_backup` | `do_restore_manager()` |
| --- | --- | --- | --- | --- |
| `unpatched` | `unpatched` / `not_applicable` | `unpatched` | `True`（允许随版本更新刷新 `.agybak`） | 提示未打补丁需二次确认 |
| `patched` | `patched` / `not_applicable` | `patched` | `False`（保留原版 `.agybak`） | 允许直接恢复 |
| `patched` | `unpatched`（**本机当前状态**） | `partial` | `False`（保留原版 `.agybak`） | 允许直接恢复 |
| 其他混合状态 | — | `partial` | `False`（保留原版 `.agybak`） | 允许直接恢复 |

---

## 5. 后续补丁开发的准备与工程改进清单

### 5.1 当时（v1.3.9）的待改进点与后续落地情况

> **注（v1.4.0 更新）**：下述四项改进已在 v1.3.10–v1.4.0 中完成落地（含主菜单 `partial` 细分状态提示、PE/ELF/Mach-O 可执行区段只读保护及端到端合成样本测试）；关于 `agy` CLI 双链路与多门控分析详见 [agy-cli-technical-summary.md](./agy-cli-technical-summary.md)。

1. **CLI 主屏状态区分 `partial`**：
   - 现状：[cli.py](../source/patcher/cli.py#L256-L258) 仅调用 `is_mgr_patched()`（布尔值），导致本机 `partial` 状态在主菜单被笼统显示为 `not patched`。
   - 建议：改用 `get_status(manager_path)`，将 `partial` 明确渲染为 `partially patched (missing client gate)`（黄色提示），便于用户一眼识别旧版补丁需要升级补齐。
2. **`do_patch_manager()` 的 `partially_patched` 提示边界**：
   - 现状：[patcher.py](../source/patcher/manager/patcher.py#L357-L360) 仅判断 `kind == "patched" or client_state == "patched"`；若出现 `kind == "unpatched"` 且 `client_state == "partial"` 时会跳过提示语（虽不影响 `refresh_backup = False` 与正常写入）。
   - 建议：改为 `client_state in ("patched", "partial")` 或直接复用与 `get_status()` 一致的状态判定函数，消除重复条件逻辑。
3. **Gate 2 精准作用域替换的可选演进**：
   - 现状：全局替换所有 23 处 `b"ineligible"` 简单稳定，但会顺带改写 11 处 `QuotaSummary` / 函数名符号和 3 处 CCPA 遥测键。
   - 风险预案：
     - 若未来版本在 `.text` 附近或关键非认证逻辑中引入含 `ineligible` 的新标识符，全量替换可能产生误伤；可演进为**仅在 `.rdata` 范围内匹配**，或只精准替换类别 A（`AuthResult` 描述符/标签）与类别 B（`LoadCodeAssistResponse` 描述符/标签）。
     - 若未来版本将 ConnectRPC / `LoadCodeAssist` 通信从 JSON 切换为纯 Protobuf 二进制 wire format（仅依赖 field number `3` / `5`，不再依赖字段名），纯字符串重命名将失效，届时需要转向解析对应的 Go 校验逻辑（例如 `ValidateAndOnboardAccount` 中对 `IneligibleTiers` 的处理分支）。
4. **测试覆盖与仓库卫生**：
   - 现状：[test_manager_ineligible.py](../source/test_manager_ineligible.py) 仅覆盖 4 个纯函数测试，尚未覆盖 `get_status()` 状态矩阵、`do_patch_manager()` 补全流程、`_make_backup()` 原版备份保护、`do_restore_manager()` 以及 ARM64 `MANAGER_GATE_ARM64`。
   - 建议：新增基于 `tempfile.TemporaryDirectory` 的端到端单元测试（x64 + arm64 合成样本）；同时在仓库根目录补充 `.gitignore` 忽略 `source/dist/`、`source/build/`、`*.spec`、`__pycache__/`。

### 5.2 后续新版本（2.38+）升级时的标准排查流程

当 Antigravity APP 发布新版本导致现有补丁提示 `signature not found` 或认证仍被拦截时，可按以下只读排查步骤定位变化：

1. **提取基础信息**：读取 `resources/app.asar` 中的 `package.json` 版本与 `resources/app-update.yml`，检查 `resources/bin/language_server.exe` 大小、PE 节表与 Go 版本。
2. **检查 Gate 1 唯一性**：在 `language_server.exe` 中用 `MANAGER_GATE.resolve()` 测试是否唯一命中；若未命中，解析 Go `pclntab`（magic `0xfffffff1`）查找 `(*PersonalAuthValidator).Validate` 及其调用的 `ValidateAndOnboardAccount`，对比 `HasValidAuth` 结构体字段偏移与分支指令变化（x64 / arm64 均需确认）。
3. **审计 Gate 2 分布**：统计 `b"ineligible"` 在各 PE 节的分布，确认：
   - `.text` 段命中数为 `0`；
   - `AuthResult`（`exa.language_server_pb.IneligibleInfo`）与 `LoadCodeAssistResponse`（`ineligible_tiers` / `ineligibleTiers`）描述符仍在 `.rdata` 中且字段名未变更；
   - 是否新增其他客户端资格门控字段。
4. **回归验证与构建**：在隔离环境运行单元测试与合成二进制端到端测试后，按 [build.txt](../source/build.txt) 构建产物并做启动冒烟校验。

---

## 6. 范围与边界提醒

- **服务端限制不变**：本仓库的补丁机制仅处理客户端侧门控；若服务端接口基于出口 IP 直接拒绝，仍需要受支持地区的网络出口。
- **未覆盖的其他失败分支**：`AuthResult.failure_details` 中的 `verification_required`、`tos_violation`、`general_error`、`project_required`，以及 `EnterpriseAuthValidator` / `InternalAuthValidator` 均不在现有补丁覆盖范围内。
- **自动更新覆盖**：`resources/app-update.yml` 启用的自动更新会在升级时替换 `language_server.exe`，升级后需重新执行 patcher。

---

## 7. 新版本适配记录：2.41.1（2026-12-15）

> **采样日期**：2026-12-15  
> **目标样本**：Windows x64 `Antigravity APP 2.41.1`（本机 `%LOCALAPPDATA%\Programs\antigravity`）  
> **对应 Patcher 基线**：本仓库 `patcher-core`（`MANAGER_AUTH_X64_SIG` / `MANAGER_AUTH_X64_PATCHED` 放宽 disp32 通配）

### 7.1 版本与组件基线

| 组件 | 相对路径（安装目录下） | 大小 | 版本 / 构建特征 | Authenticode 签名 |
| --- | --- | ---: | --- | --- |
| Electron 壳主程序 | `Antigravity.exe` | 246,746,776 B | FileVersion `2.41.1` | `NotSigned` |
| Electron 版本文件 | `version` | 6 B | `44.9.1` | — |
| Electron 应用包 | `resources/app.asar` | 7,675,748 B | `package.json` `version: "2.41.1"`，入口 `dist/main.js` | — |
| Go 核心后端 | `resources/bin/language_server.exe` | 239,346,328 B | PE64 x86-64，Go `go1.28-20261207-RC00 cl/1038649476 +747bcf6f41`（`X:boringcrypto,nogolistexportnewformat,noruntimecgopurego`） | **已签名**（`SecurityDir` 非空） |
| 自动更新配置 | `resources/app-update.yml` | 144 B | `provider: generic`，`antigravity-hub-auto-updater` | — |

与 2.37.0 的关键差异：
- `language_server.exe` 体积由 215,160,320 B 增至 **239,346,328 B**（+24,186,008 B），Go 工具链由 1.26 升至 **1.28 RC**。
- 2.37.0 的 Windows 后端为 `NotSigned`，2.41.1 起附带 **Authenticode 签名**（`ag-patcher status` 输出 `had_authenticode=true`，打补丁后会提示原签名失效）。

### 7.2 `language_server.exe` 二进制布局（PE64，2.41.1）

`ImageBase = 0x140000000`，关键节：

| 节名 | 文件偏移范围 (`raw`) | 原始大小 | RVA | VA | 权限 |
| --- | --- | ---: | --- | --- | --- |
| `.text` | `0x00000600 .. 0x04818200` | `0x04817c00` | `0x00001000` | `0x140001000` | `XR` |
| `.rdata` | `0x04818200 .. 0x0bdac400` | `0x07594200` | `0x04819000` | `0x144819000` | `R` |
| `.data` | `0x0bdac400 .. 0x0ddefc00` | `0x02043800` | `0x0bdae000` | `0x14bdae000` | `RW` |
| `.pdata` | `0x0ddefc00 .. 0x0e1f2000` | `0x00402400` | `0x0de96000` | `0x14de96000` | `R` |
| `protodes` | `0x0e1f8600 .. 0x0e203c00` | `0x0000b600` | `0x0e2a5000` | `0x14e2a5000` | `R` |
| `.reloc` | `0x0e203c00 .. 0x0e43fa00` | `0x0023be00` | `0x0e2b1000` | `0x14e2b1000` | `R` |

地址换算（`.text` 与 `.rdata` 均满足）：
- `file_off = 0x600 + entryoff`（`entryoff` 为 `pclntab` 的 `text_rel`），`VA = 0x140001000 + entryoff = file_off + 0x140000a00`。

Go `pclntab`（Go 1.20+ 格式，magic `0xfffffff1`）：
- 文件偏移 **`0x05990880`**；`nfunc = 258,488`，`nfiles = 6,915`，`funcnameOffset = 0x48`，`cuOffset = 0x1cab048`，`filetabOffset = 0x1d4fa10`，`pctabOffset = 0x1dbdba0`，`pclnOffset = 0x29e6570`。
- `functab` 位于 `H + pclnOffset`，每项 `(entryoff: u32, funcoff: u32)`；`_func` 位于 `H + pclnOffset + funcoff`，`nameOff` 位于 `_func + 4`，函数名在 `H + funcnameOffset + nameOff` 的 NUL 结尾字符串。

2.41.1 关键业务函数（`file` 偏移）：

| 函数全名（省略 `google3/third_party/jetski/language_server/` 前缀） | entryoff | file 范围 | 大小 |
| --- | --- | --- | ---: |
| `auth_client/authclient.(*PersonalAuthValidator).Validate` | `0x245f840` | `0x245fe40 .. 0x2460080` | 576 B |
| `auth_client/authclient.(*InternalAuthValidator).Validate` | `0x245f680` | `0x245fc80 .. 0x245fe40` | 448 B |
| `auth_client/authclient.(*EnterpriseAuthValidator).Validate` | `0x245fb80` | `0x2460180 .. 0x2460aa0` | 2,336 B |
| `auth_client/authclient.ValidateAndOnboardAccount` | `0x24604a0` | `0x2460aa0 .. 0x2460e60` | 960 B |
| `auth_client/authclient.(*AuthClient).GetAuthStatus` | `0x24393c0` | `0x24399c0 .. 0x2439e40` | 1,152 B |
| `code_assist_client/codeassistclient.(*CodeAssistClient).fetchLoadCodeAssistResponse` | `0x23fe460` | `0x23fea60 .. 0x23ffde0` | 4,992 B |

### 7.3 Gate 1 变化与 Patcher 适配

- **命中位置**：`(*PersonalAuthValidator).Validate` 内偏移 `+0xe1`，文件偏移 **`0x245ff21`**（VA `0x142460921`），全文件唯一命中。
- **2.41.1 原始字节**（18 B）：
  ```
  80 78 08 00 74 47 48 8b 94 24 88 00 00 00 48 89 50 60
  cmp byte ptr [rax+8], 0 ; je +0x47 ; mov rdx, [rsp+0x88] ; mov [rax+0x60], rdx
  ```
- **2.37.0 对照**：
  ```
  80 78 08 00 74 3b 48 8b 54 24 70 48 89 50 60     ; je +0x3b ; mov rdx, [rsp+0x70]（disp8 形式）
  80 78 08 00 74 2d 48 8b 94 24 90 00 00 00 48 89 50 60 ; je +0x2d ; mov rdx, [rsp+0x90]（disp32 形式）
  ```
- **失配原因**：2.41.1 中 `mov rdx, [rsp+disp32]` 的栈槽由 `[rsp+0x90]` 漂移到 **`[rsp+0x88]`**（编码 `88 00 00 00`），条件跳转偏移由 `0x3b/0x2d` 变为 `0x47`。旧签名第一分支仅接受 disp8（`48 8b 54 24 70`），第二分支硬编码 `90 00 00 00`，因此两者均不命中，`ag-patcher status` 报 `eligibility_state=unknown`。
- **修复字节（等长 6 B）**：
  ```
  c6 40 08 01 90 90   ; mov byte ptr [rax+8], 1 ; nop ; nop
  ```
  补丁后紧接原后继指令 `48 8b 94 24 88 00 00 00 48 89 50 60`（`mov rdx,[rsp+0x88]; mov [rax+0x60],rdx`），随后是 `mov rdx,[rsp+0x90]; mov [rax+0x68],rdx`。
- **`patcher-core` 适配**（`crates/patcher-core/src/gates.rs`）：将 `MANAGER_AUTH_X64_SIG` 与 `MANAGER_AUTH_X64_PATCHED` 的 disp32 分支放宽为：
  ```rust
  const MANAGER_AUTH_X64_SIG: &str = r"(?:\x80\x78\x08\x00\x74.\x48\x8b.\x24.\x48\x89.\x60|\x80\x78\x08\x00\x74.\x48\x8b\x94\x24....\x48\x89\x50\x60)";
  const MANAGER_AUTH_X64_PATCHED: &str = r"(?:\xc6\x40\x08\x01\x90\x90\x48\x8b.\x24.\x48\x89.\x60|\xc6\x40\x08\x01\x90\x90\x48\x8b\x94\x24....\x48\x89\x50\x60)";
  ```
  `crates/patcher-core/src/lib.rs` 的 `manager_dual_gate_and_client_gate_roundtrip` 增加 2.41.1 样本（`80 78 08 00 74 47 48 8b 94 24 88 00 00 00 48 89 50 60`）。

### 7.4 Gate 2：`ineligible -> inexigible` 全量 25 处 `.rdata` 审计（2.41.1）

- `b"ineligible"` 共命中 **25 处**（2.37.0 为 23 处），**全部位于 `.rdata`**，`.text` 指令段 0 处；`b"inexigible"` 原版 0 处。
- 等长替换（10 B → 10 B）后文件大小与全部节偏移不变。

| 类别 | 数量 | 文件偏移 | 说明 |
| --- | ---: | --- | --- |
| A. `AuthResult.ineligible` | 3 | `0x052013eb`, `0x05201427`, `0x0af3749f` | Protobuf `name`/`json_name` 与 Go struct tag（`bytes,3,opt,name=ineligible,proto3,oneof`） |
| B. `LoadCodeAssistResponse.ineligible_tiers` | 5 | `0x04db9eaf`, `0x04db9efe`, `0x0b182cf4`, `0x0b182d0a`, `0x0b182d28` | 描述符 `ineligible_tiers` / `ineligibleTiers` 与 struct tag |
| C. 独立字符串常量 | 3 | `0x04890719`, `0x048aabdd`, `0x04944c76` | 字符串池 `"ineligible"`、日志 `"ineligible:"`、`account_ineligible` |
| D. CCPA 遥测键名 | 3 | `0x0499fe5e`, `0x049daa9a`, `0x049fd73a` | `ccpa_ineligible_tier_id` / `_reason_code` / `_reason_message` |
| E. `QuotaSummary` 与函数符号名 | 11 | `0x04c08688`, `0x04c086ea`, `0x04c4c959`, `0x04c4c9c2`, `0x06ba0a2a`, `0x0b6e01be`, `0x0b6e01d5`, `0x0b6e0240`, `0x0b702521`, `0x0b702538`, `0x0b7025aa` | `v1main`/`v1internal` 两套 `QuotaSummary` 的 `ineligible_reason`/`ineligibleReason` 描述符与 tag（10 处）及 `pclntab` 函数名 `codeassistclient.ineligibleReasonsMatch`（`0x06ba0a2a`） |

> 相对 2.37.0 新增的 2 处均在类别 C（字符串常量）：`ineligible:`（`0x048aabdd`）与 `account_ineligible`（`0x04944c76`）；A/B/D/E 四类数量与归属结构不变，均仍为 `.rdata` 中的只读字符串，全局等长替换策略继续适用。

### 7.5 实机打补丁与验证（2026-12-15）

```text
> ag-patcher patch --target app
[OK] patch Antigravity APP (C:\Users\Administrator\AppData\Local\Programs\antigravity\resources\bin\language_server.exe)
     -> changed=true, applied=["hasValidAuth=true (x64) @ 0x245ff21", "ineligible->inexigible (25x)"]
[!] Original Windows Authenticode signature invalidated; keep .agybak to restore if Smart App Control is enforced.
```

- 备份：`resources/bin/language_server.exe.agybak`（239,346,328 B，原版 25 处 `ineligible` 保持不变）。
- 校验：补丁后 `ineligible` 0 处、`inexigible` 25 处；与原版相比仅 **30 字节**不同（Gate 1 的 5 字节 + 25 处字符串各 1 字节：`l` → `x`），文件大小不变。
- 状态：`ag-patcher status --target app` → `eligibility_state: patched`、`backup_exists: true`、`orchestrator_state: unpatched`（本次仅处理资格解限）。
- 回归：`cargo test -p patcher-core` 全部通过；重建 release workspace 并刷新 `dist/AgDeck`。

### 7.6 2.41.3 复验（2026-12-18）

> **采样日期**：2026-12-18  
> **目标样本**：自动更新后的 `Antigravity APP 2.41.3`（`language_server.exe` 239,342,232 B，`2026-12-18 03:26`，`app.asar` `version: "2.41.3"`）

- **工具链与签名不变**：`go1.28-20261207-RC00 cl/1038649476 +747bcf6f41`，仍带 Authenticode 签名（`had_authenticode=true`）。
- **布局变化**：文件大小 239,342,232 B（较 2.41.1 的 239,346,328 B 少 4,096 B）；`pclntab` 偏移 **`0x05990220`**（`nfunc = 258,483`，`nfiles = 6,915`，`funcnameOffset = 0x48`，`cuOffset = 0x1caade8`，`filetabOffset = 0x1d4f7b0`，`pctabOffset = 0x1dbd940`，`pclnOffset = 0x29e6128`）；`.text` `raw 0x600 / RS 0x04817600`，`.rdata` `raw 0x04817c00 / RS 0x07593800`，`.data` `raw 0x0bdab400 / RS 0x02043800`，`.pdata` `raw 0x0ddeec00 / RS 0x00402400`，`protodes` `raw 0x0e1f7600 / RS 0x0000b600`，`.reloc` `raw 0x0e202c00 / RS 0x0023be00`。

2.41.3 关键业务函数（`file` 偏移，整体较 2.41.1 前移 `0x580`）：

| 函数全名（省略 `google3/third_party/jetski/language_server/` 前缀） | file 范围 | 大小 |
| --- | --- | ---: |
| `auth_client/authclient.(*PersonalAuthValidator).Validate` | `0x245f8c0 .. 0x245fb00` | 576 B |
| `auth_client/authclient.(*InternalAuthValidator).Validate` | `0x245f700 .. 0x245f8c0` | 448 B |
| `auth_client/authclient.(*EnterpriseAuthValidator).Validate` | `0x245fc00 .. 0x2460520` | 2,336 B |
| `auth_client/authclient.ValidateAndOnboardAccount` | `0x2460520 .. 0x24608e0` | 960 B |
| `auth_client/authclient.(*AuthClient).GetAuthStatus` | `0x2439440 .. 0x24398c0` | 1,152 B |
| `code_assist_client/codeassistclient.(*CodeAssistClient).fetchLoadCodeAssistResponse` | `0x23fe560 .. 0x23ff8e0` | 4,992 B |

- **Gate 1 直接命中**：文件偏移 **`0x245f9a1`**（`(*PersonalAuthValidator).Validate` 内 `+0xe1`，较 2.41.1 的 `0x245ff21` 前移 `0x580`），原版字节与 2.41.1 完全一致（`80 78 08 00 74 47 48 8b 94 24 88 00 00 00 48 89 50 60`），现有 `MANAGER_AUTH_X64_SIG` 通配签名无需改动。
- **Gate 2 不变**：`b"ineligible"` 仍为 **25 处**且全部位于 `.rdata`（`.text` 0 处）。2.41.3 全量偏移：

| # | 文件偏移 | 类别 | # | 文件偏移 | 类别 |
| -: | --- | :-: | -: | --- | :-: |
| 01 | `0x04890119` | C（`"ineligible"`） | 14 | `0x05200dc6` | A（`AuthResult` json_name） |
| 02 | `0x048aa5dd` | C（`"ineligible:"`） | 15 | `0x06ba03ca` | E（`ineligibleReasonsMatch` 符号） |
| 03 | `0x04944676` | C（`account_ineligible`） | 16 | `0x0af36627` | A（Go struct tag） |
| 04 | `0x0499f85e` | D（`ccpa_ineligible_tier_id`） | 17 | `0x0b181e7c` | B（`ineligible_tiers` tag） |
| 05 | `0x049da49a` | D（`ccpa_ineligible_reason_code`） | 18 | `0x0b181e92` | B（`json=ineligibleTiers`） |
| 06 | `0x049fd13a` | D（`ccpa_ineligible_reason_message`） | 19 | `0x0b181eb0` | B（`json:"ineligible_tiers,omitempty"`） |
| 07 | `0x04c08027` | E（`v1main.QuotaSummary` name） | 20 | `0x0b6df346` | E（`v1main` tag name） |
| 08 | `0x04c08089` | E（`v1main.QuotaSummary` json_name） | 21 | `0x0b6df35d` | E（`v1main` tag json） |
| 09 | `0x04c4c2f8` | E（`v1internal.QuotaSummary` name） | 22 | `0x0b6df3c8` | E（`v1main` struct json tag） |
| 10 | `0x04c4c361` | E（`v1internal.QuotaSummary` json_name） | 23 | `0x0b7016a9` | E（`v1internal` tag name） |
| 11 | `0x04db984e` | B（`ineligible_tiers` 描述符） | 24 | `0x0b7016c0` | E（`v1internal` tag json） |
| 12 | `0x04db989d` | B（`ineligibleTiers` 描述符） | 25 | `0x0b701732` | E（`v1internal` struct json tag） |
| 13 | `0x05200d8a` | A（`AuthResult` name） | | | |

- **实机结果**：`ag-patcher patch --target app` → `applied=["hasValidAuth=true (x64) @ 0x245f9a1", "ineligible->inexigible (25x)"]`；自动更新后旧 `.agybak` 已被清除，补丁重新生成 2.41.3 原版备份（239,342,232 B）；补丁前后仅 30 字节不同（Gate 1 5 字节 + 25 处字符串各 1 字节），`ineligible` 0 处 / `inexigible` 25 处；`agdeck patch status` → `app 2.41.3 patched`。
- **结论**：2.41.3 为同系列小版本，全部门控偏移随二进制布局前移但字节模式不变；`patcher-core` 通过字节签名动态定位，无需新增门控，直接重打补丁即可。

### 7.7 2.42.0 复验（2026-12-19）

> **采样日期**：2026-12-19  
> **目标样本**：自动更新后的 `Antigravity APP 2.42.0`（`language_server.exe` 251,691,160 B，`2026-12-18 05:09`，`app.asar` `version: "2.42.0"`）

- **工具链变化**：Go 由 `cl/1038649476` 升级为 **`go1.28-20261211-RC00 cl/1042562424 +8b66a5f510`**（与 agy 1.6.0/1.6.1 同批次）；仍带 Authenticode 签名。文件体积 +12,348,928 B（239,342,232 → 251,691,160 B）。
- **布局**：`pclntab` 偏移 **`0x05dc5e20`**（`nfunc = 267,522`，`nfiles = 6,995`，`funcnameOffset = 0x48`，`cuOffset = 0x1dcecf8`，`filetabOffset = 0x1e767e0`，`pctabOffset = 0x1ee6168`，`pclnOffset = 0x2bf4620`）；`.text` `raw 0x600 / RS 0x04c1b400`，`.rdata` `raw 0x04c1ba00 / RS 0x079e8e00`，`.data` `raw 0x0c604800 / RS 0x0237c200`，`.pdata` `raw 0x0e980a00 / RS 0x0042b000`，`protodes` `raw 0x0edb2000 / RS 0x0000b600`，`.reloc` `raw 0x0edbd600 / RS 0x00248200`。

2.42.0 关键业务函数（`file` 偏移）：

| 函数全名（省略 `google3/third_party/jetski/language_server/` 前缀） | file 范围 | 大小 |
| --- | --- | ---: |
| `auth_client/authclient.(*PersonalAuthValidator).Validate` | `0x2534fc0 .. 0x2535200` | 576 B |
| `auth_client/authclient.(*InternalAuthValidator).Validate` | `0x2534d60 .. 0x2534fc0` | 608 B（2.41.3 为 448 B） |
| `auth_client/authclient.(*EnterpriseAuthValidator).Validate` | `0x2535300 .. 0x2535c20` | 2,336 B |
| `auth_client/authclient.ValidateAndOnboardAccount` | `0x2535c20 .. 0x2536360` | 1,856 B（2.41.3 为 960 B） |
| `auth_client/authclient.(*AuthClient).GetAuthStatus` | `0x25099e0 .. 0x2509e60` | 1,152 B |
| `code_assist_client/codeassistclient.(*CodeAssistClient).fetchLoadCodeAssistResponse` | `0x24cac40 .. 0x24cbfc0` | 4,992 B |

- **Gate 1 直接命中**：文件偏移 **`0x25350a1`**（`(*PersonalAuthValidator).Validate` 内 `+0xe1`），字节与 2.41.1/2.41.3 完全一致（`80 78 08 00 74 47 48 8b 94 24 88 00 00 00 48 89 50 60`），现有 `MANAGER_AUTH_X64_SIG` 通配签名无需改动；`ValidateAndOnboardAccount` / `InternalAuthValidator` 体积变化未影响门控结构。
- **Gate 2 不变**：`b"ineligible"` 仍为 **25 处**且全部位于 `.rdata`（`.text` 0 处），偏移：
  `0x04c94533, 0x04caec46, 0x04d4a133, 0x04da63fb, 0x04de1c8c, 0x04e0513b, 0x0502322c, 0x0502328e, 0x05067efe, 0x05067f67, 0x051d6693, 0x051d66e2, 0x05629ff0, 0x0562a02c, 0x0703c8da, 0x0b7322cb, 0x0b986e60, 0x0b986e76, 0x0b986e94, 0x0bf10c67, 0x0bf10c7e, 0x0bf10ce9, 0x0bf356ce, 0x0bf356e5, 0x0bf35757`
- **实机结果**：`ag-patcher patch --target app` → `applied=["hasValidAuth=true (x64) @ 0x25350a1", "ineligible->inexigible (25x)"]`；重新生成 2.42.0 原版 `.agybak`（251,691,160 B）；仅 30 字节不同（Gate 1 5 字节 + 25 处字符串各 1 字节）；`ineligible` 0 处 / `inexigible` 25 处；状态 `patched`。
- **结论**：2.42.0 虽跨 Go 工具链批次且部分认证函数体积变化，但双门控字节模式未变，v0.2.3 的 `patcher-core` 直接命中，无需新增门控。
