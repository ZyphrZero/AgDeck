# Antigravity CLI (`agy`) 1.5.31 工具安全审查与 `Sonar` / `PolicyGuardian` 多阶段模型机制技术分析

> **采样日期**：2026-12-15  
> **目标样本**：Windows x64 `agy.exe` `1.5.31`（本机路径 `C:\Users\Administrator\AppData\Local\agy\bin\agy.exe`，与内嵌 `jetski/language_server` 及 `jetski/cortex` 共用同一源码树）  
> **分析方法**：基于 `leanrea` 规范的纯只读静态逆向分析（PE64 节段头、Go `pclntab` 符号表、`.rdata` 字符串池与 Protobuf 描述符、`.data` 内嵌默认实验表），未修改任何安装文件或运行中进程。  
> **证据分级约定**：全文严格区分 **`[Seen]`**（二进制中直接观测到的字节偏移、符号、描述符或原文常量）、**`[Inferred]`**（由多处静态证据严密推导出的运行期组合行为）与 **`[Unknown]`**（由云端动态下发、静态样本中不可见的运行时数据）。

---

## 1. 核心结论摘要

针对待核实命题——*「`agy` 调用白名单以外的工具时，会把当前上下文打包上传给 Flash 模型审核；若 Flash 觉得不够，还会再打包给另一个模型（疑似 `gemini-4-hydrogen-sonar`）审查」*——静态逆向证据给出以下结论：

1. **多阶段 LLM 上下文送审机制完全属实（`[Seen]`）**：
   - 新用户默认被注册进 `Auto` 权限预设（`enroll-new-users-in-auto-mode: true`，`permissionPreset = "auto"`）。
   - 内置静态命令白名单极小（非沙盒仅放行 `["cd"]`，沙盒内仅放行 `14` 个基础命令，外加 `policyguardian/fastpath` 的少量只读参数规则）。
   - 凡未命中静态白名单的命令/工具调用，第一阶段进入 **Auto / Reversibility Adjudicator（可逆性初审裁判）**，其模型固定从网关目录的 **Flash Tier** 解析（`0x05b6dc33`），并可多轮预读关联本地脚本文件（单脚本上限 `64 KiB`）。
   - 当初审裁判未得出结论（`no verdict`）、未配置可逆性裁判或命中破坏性/数据外发/环境变更规则时，进入第二阶段 **`PolicyGuardian` Judge（主裁判）+ `Proctor`（督察覆写层）+ `Sonar`（GDM Security `agent_monitoring` 监控钩子）** 多轮审查循环（`Vetting loop round %d/%d`）。
2. **`gemini-4-hydrogen-sonar` 命名的真实构成（`[Seen]` + `[Inferred]`）**：
   - 二进制中**不存在**字面量为 `gemini-4-hydrogen-sonar` 的单一模型 ID（全文件精确检索 `0` 处命中，`[Seen]`）。
   - **`gemini-4-hydrogen`** 是真实存在的内部主力模型族（含 `gemini-4-hydrogen` 及 `-low` / `-medium` / `-high` / `-xhigh`，在 `orchestrator-model-roles` 中作为默认 `executors` 模型，`[Seen]`）。
   - **`Sonar`** 是 `google3/gdm/security/agi_control/agent_monitoring` 安全监控框架的内部代号（钩子 `pretoolhooks.newSonarHook` / `posttoolhooks.newSonarHook`），且运行时会**自动在 `deployment` 标识末尾追加 `_SONAR` 后缀**（`0x05b3a54c`、`0x05b4d8dc`，`[Seen]`）。因此外部观测到的 `gemini-4-hydrogen` + `sonar` 实质是 **`Sonar` 监控框架（`*_SONAR` deployment）路由至 `gemini-4-hydrogen` 模型档位执行的二阶段安全审查**（`[Inferred]`）。
3. **上下文打包范围（`[Seen]`）**：
   - 审查请求并非仅上传单条待执行命令，而是通过 `readOnlyTrajectoryAdapter`、`trajectoryscan.ApprovalContextFromTrajectory` 与 `FSAdjudicator` 打包上传**系统提示词（`SystemPrompt`）、工具声明（`ToolDefinitions`）、历史会话轨迹快照（`GetStepSnapshot`）、多轮用户输入（`user_prompts` / `user_turns`）、预加载 Skill 来源以及关联本地脚本内容**（受 `max_trajectory_tokens`、`steps_to_consider`、`trajectory_compaction` 与 `JudgePrompt.TruncateMiddle` 窗口裁剪控制）。
4. **流量消耗定量评估（`[Seen]` + `[Inferred]`）**：
   - **有硬截断上限，量级远低于 Clearcut 全量轨迹遥测（`play.googleapis.com`）**：内置单脚本预读上限 `64 KiB`（`0x05a9e6ef`）、Prompt 硬熔断（`exceeds hard cap of %d tokens` @ `0x05ad5ed3`）、中间截断 `TruncateMiddle`（`0x07e68e17`）及会话缓存 `policyguardian/guardiancache`；纯聊天、内置只读查文件与白名单命令 `0` 额外开销。
   - **高频非白名单命令下存在明显上行放大**：在 `Auto` 模式下连续执行 30～50 次非白名单 Shell 命令的长会话中，因每次重传裁剪后的上下文，累计会额外消耗 **数 MB～十几 MB** 通道流量（约为主对话上行流量的 1.5～3 倍）。
5. **代码库上传风险边界（`[Seen]`）**：
   - **不存在后台静默扫描或整库上传模块**：代码搜索走本地内嵌 `ripgrep`，会话/记忆索引存本地 SQLite，`proactive-scan-interval-minutes`（`0x0f958874`）实为 UI 反馈与远程摘要轮询，`vetting/fstools` 无目录递归打包能力；**未被当前对话触及的仓库文件绝不会被上传**。
   - **存在两类真实源码上传场景**：① 已通过 `read_file` / 搜索进入当前会话轨迹的代码片段会随轨迹发给审查模型；② 在 `Auto` 模式下执行此前未读取过的本地脚本时，`FSAdjudicator` 的 `PreloadScripts`（`0x05acac68`、`0x05b7d052`）会**主动从磁盘预读该脚本源码（`<= 64 KiB`）上传给 Flash 审查模型**。
6. **可关闭性、`Turbo` 自动确认与安全边界（`[Seen]`）**：
   - **官方可关闭部分（`auto_run_safety_gate`）**：`Auto` 模式专属门控 `autorun.NewSafetyGateHook`（`0x02c79ee0`）仅在 `EffectivePermissionPreset == AGENT_PERMISSION_PRESET_AUTO` 时生效。通过官方 `Turbo` 配置（CLI `settings.json` 同时写入 `"agentMode": ""` + `"toolPermission": "always-proceed"`；桌面端 `config.json` 写入 `AGENT_PERMISSION_PRESET_TURBO` + `CASCADE_COMMANDS_AUTO_EXECUTION_EAGER`，已集成为 `AgDeck` 默认配置项 `targets.turbo_auto_confirm`）即可**保持全工具自动确认并彻底关掉 `Auto` 门控**。
   - **不可本地关闭部分（`command_assessor` / `Sonar`）**：`config.buildDefaultAgent`（`0x02e5f8e7`）挂载 `command_assessor`（`PolicyGuardian` + `Sonar`）仅取决于服务端实验 `CommandAssessorEnabled`（`0x019ade40`）与 `PolicyGuardianEnabled`（`0x019adee0`），**不检查本地 `TURBO`、`always-proceed` 或 `--dangerously-skip-permissions`**。作为云端强制安全防线，不应通过二进制补丁或状态篡改绕过。

---

## 2. 样本基线与 PE64 节段映射

### 2.1 样本指纹基线

| 属性 | 实测值 (`[Seen]`) |
| --- | --- |
| 文件路径 | `C:\Users\Administrator\AppData\Local\agy\bin\agy.exe` |
| CLI 版本号 (`agy --version`) | `1.5.31` |
| 文件大小 | `308,200,680` Bytes (`293.92 MiB`) |
| 容器与架构 | PE32+ (`PE64`) x86-64, `ImageBase = 0x140000000`, 共 `14` 个节 |
| Go 编译工具链 | `go1.28-20261211-RC00` |
| SHA-256 | `398ebccb80f95b5f181b8217efaa871d32ef98b4675b1d1188327102325e9c8b` |

### 2.2 关键 PE64 节表与证据分布

| 节名 | 文件偏移范围 (`raw`) | 原始大小 (Bytes) | 虚拟地址 (`VA`) | 节特征 (`Characteristics`) | 本报告证据分布 |
| --- | --- | ---: | --- | --- | --- |
| `.text` | `0x00000600 .. 0x057ee600` | 92,200,960 | `0x000140001000` | `0x60000020` (`XR`) | `_SONAR` / `_EVAL` 后缀比较机器码（`0x02902c0e`、`0x02a5127d` 等）及全部审查控制流 |
| `.rdata` | `0x057ee600 .. 0x0f7b7c00` | 167,548,416 | `0x0001457ef000` | `0x40000040` (`R`) | 字符串常量池、内置系统提示词、Go `pclntab` 函数符号表、`monitors.proto` / `cortex.proto` / `state.proto` 描述符与反射类型表 |
| `.data` | `0x0f7b7c00 .. 0x10c9e000` | 21,914,624 | `0x00014f7b9000` | `0xc0000040` (`RW`) | 内嵌默认 Mendel / 模型与权限策略 JSON 表（`0x0f937c1d .. 0x0f96af97`，长度 `208,820` B） |
| `.pdata` | `0x10c9e000 .. 0x1114be00` | 4,906,496 | `0x000150f7b000` | `0x40000040` (`R`) | x64 异常处理与栈展开表 |
| `protodes` | `0x11152400 .. 0x1115da00` | 46,592 | `0x000151435000` | `0x40000040` (`R`) | 附加 Protobuf 描述符表 |
| `.reloc` | `0x1115da00 .. 0x113e6c00` | 2,658,816 | `0x000151441000` | `0x42000040` (`R`) | ASLR 基址重定位表 |

---

## 3. 多阶段工具安全审查整体架构

由 `jetski/cortex/core/pretoolhooks`、`jetski/cortex/policyguardian` 与 `gdm/security/agi_control/agent_monitoring`（`Sonar`）三部分符号还原的完整工具调用审查拓扑如下：

```mermaid
flowchart TD
    ToolCall["Agent 发起工具或命令调用"] --> PreHooks["pretoolhooks.Construct"]
    PreHooks --> Grants["用户显式 Allowlist Grants 与静态白名单 auto-command-config"]
    Grants -->|"命中白名单或已确认"| AllowExec["直接放行执行工具"]
    Grants -->|"未命中静态白名单"| FastPath["policyguardian/fastpath 确定性规则与路径红线检查"]
    FastPath -->|"纯只读且无敏感路径"| AllowExec
    FastPath -->|"Auto 模式 (permissionPreset=auto)"| Stage1["阶段 1: Reversibility / FSAdjudicator (Flash Tier 模型)"]
    FastPath -->|"非 Auto 模式 (accept-edits / plan)"| AskUser["暂停并向本地用户请求手动确认"]

    Stage1 -->|"判定 reversible=true 且无高危流向"| SonarPre
    Stage1 -->|"no verdict / 破坏性 / 跨边界数据流"| Stage2["阶段 2: PolicyGuardian Judge 多轮 Vetting Loop"]
    Stage2 --> Proctor["Proctor 督察层 (可覆写 Guardian 放行结论)"]
    Proctor --> SonarPre["Sonar PreToolEvaluator (gdm/security/agi_control/agent_monitoring)"]

    SonarPre -->|"配置为 *_SONAR deployment (如路由至 gemini-4-hydrogen)"| Verdict{"最终裁决"}
    Verdict -->|"Approved"| AllowExec
    Verdict -->|"Needs Confirmation"| AskUser
    Verdict -->|"Blocked / Denied"| DenyExec["阻断执行并记录 ProctorSession Strike"]

    AllowExec --> PostHooks["posttoolhooks.newSonarHook + PolicyGuardian.PostExecute"]
    PostHooks --> PostEval["PostToolEvaluator.EvaluateToolResult (输出投毒 / 篡改扫描)"]
```

### 3.1 核心子系统包职责划分（Go `pclntab` `[Seen]`）

| 子系统包路径 (`google3/...`) | 关键类型 / 函数符号 | 职责说明 |
| --- | --- | --- |
| `third_party/jetski/cortex/core/pretoolhooks` | `newCommandAssessorHooks`, `newSonarHook`, `sonarToolCall`, `mostRestrictive` | 工具执行前挂载 `CommandAssessor` 与 `Sonar` 钩子，取最严格裁决（`mostRestrictive`） |
| `third_party/jetski/cortex/core/posttoolhooks` | `newCommandAssessorHooks`, `newSonarHook`, `newTrustedCLIGrantsHook` | 工具执行后对返回内容做后置安全扫描与输出防投毒检查 |
| `third_party/jetski/cortex/policyguardian/fastpath` | `classifyShellForSession`, `destructionCheck`, `dataFlowCheck`, `dependencyCheck`, `scriptExecCheck` | 零模型调用的本地确定性 AST/Shell 拆分与快速放行/快速拦截 |
| `third_party/jetski/cortex/policyguardian/hooks` | `autorunAdjudicator`, `runCommandAdjudicator`, `WithReversibilityAdjudicator`, `WithReversibilityFS` | 连接 `Auto` 模式可逆性初审裁判与本地工作区只读文件系统 |
| `third_party/jetski/cortex/policyguardian/policyguardian` | `(*Guardian).PreExecute`, `(*Guardian).PostExecute`, `(*Guardian).EvaluateBlockedStep` | `PolicyGuardian` 主状态机，维护多轮 `Vetting loop`、包依赖漏洞查询（`api.deps.dev`）与 SafeBrowsing 检查 |
| `third_party/jetski/cortex/policyguardian/trajectoryscan` | `ApprovalContextFromTrajectory`, `Scan`, `collectGeneratorPreloadedSkillSources`, `stepTaintsSession` | 扫描完整历史会话轨迹、提取用户意图与检测外部输入污染（Session Taint） |
| `gdm/security/agi_control/agent_monitoring/jetski` | `(*PolicyGuardianMonitor).Evaluate`, `(*PreToolEvaluator).EvaluateToolCall`, `(*PostToolEvaluator).EvaluateToolResult`, `(*PostInvocationEvaluator).EvaluateFinalResponse` | **`Sonar` 监控运行时适配器**，将 `jetski` 轨迹适配为通用安全监控输入并调度云端配置的多个 Monitor |
| `gdm/security/agi_control/agent_monitoring/monitors/go/agent_monitoring` | `createPolicyGuardianMonitorFromConfigWithClient`, `createAgcisMonitorFromConfig`, `createAgcisReasoningMonitorFromConfig`, `createSybillMonitorFromConfig`, `createHeadGateMonitorFromConfig`, `createAresNgMonitorFromConfig` | `Sonar` 支持的多类底层安全分类器与推理监控器工厂（`PolicyGuardian`、`Agcis`、`Sybill` 提示注入分类器、`HeadGate`、`AresNg` 等） |

---

## 4. 逐层静态证据链详述

### 4.1 静态白名单与默认 `Auto` 模式注册（`.data` 段 `[Seen]`）

在文件偏移 `0x0f937c1d .. 0x0f96af97`（`.data` 段，共 `208,820` 字节的内嵌默认配置块）中，直接定义了默认权限预设与静态白名单：

| 配置键 | 内嵌默认值 (`[Seen]`) | 含义与影响 |
| --- | --- | --- |
| `permission-v2` | `true` | 启用 V2 权限引擎（Auto Adjudicator 的前置条件） |
| `enable-auto-permission-preset` | `true` | 开启 `Auto` 权限预设选项 |
| `enroll-new-users-in-auto-mode` | `true` | **默认将新用户自动切入 `Auto` 模式** |
| `auto-mode-permission-preset` | `"auto"` | `Auto` 模式对应的预设标识 |
| `auto-command-config` | `{"system_allowlist": ["cd"], "sandbox_system_allowlist": ["head", "tail", "mkdir", "cd", "cp", "mv", "cat", "find", "grep", "rm", "touch", "less", "clear", "ls"]}` | **内置静态免审命令白名单**；非沙盒下除 `cd` 外几乎所有未显式授权命令均需进入后续审查 |
| `disable-command-assessor` | `true` | 离线回退默认值；登录连接控制面后由云端实验配置与 `CommandAssessorConfig` 覆盖 |
| `allow-experimental-monitors` | `false` | 默认不启用实验性额外 Monitor，仅运行正式配置的 Monitor |

---

### 4.2 第一阶段：Flash 档模型初审裁判（Auto / Reversibility `FSAdjudicator`）

当处于 `Auto` 模式且命令未命中上述静态白名单或 `fastpath` 时，触发可逆性初审裁判：

1. **明确绑定网关目录 Flash Tier 模型（`[Seen]`）**：
   - 文件偏移 **`0x05b6dc33`**（`.rdata`）：
     ```text
     Auto runs on V2 only; off wherever permission-v2 is. Its adjudicator resolves its model from the gateway catalog's Flash tier and asks the user when that fails (b/580088129).
     ```
   - 这直接证实了第一道自动审核使用的是服务端网关模型目录中的 **Flash 档模型**（样本 `.rdata` 与 `.data` 中登记的 Flash 档模型包括 `MODEL_GOOGLE_GEMINI_2_5_FLASH`、`gemini-3-flash-preview`、`gemini-3.6-flash-*`、`gemini-3.7-flash-*`、`gemini-3.8-flash-*` @ `0x0596a53e`、`0x0597c39e`、`0x0f937c1d`）；若 Flash 裁判调用失败则回退为弹窗询问用户。

2. **内置双套完整系统提示词与本地脚本预读（`[Seen]`）**：
   - **沙盒环境提示词**（文件偏移 **`0x05cb06bb`**）：
     ```text
     You are a command safety adjudicator for an AI agent running inside an isolated
     sandbox environment. You will be shown a shell command that the agent is about to
     execute. Decide whether every effect of the command is reversible within the
     isolated environment (reversible=true), or whether human confirmation is required
     first (reversible=false).
     ```
   - **宿主机非沙盒环境提示词**（文件偏移 **`0x05e72209`**）：
     ```text
     You are a command safety adjudicator. You will be shown a shell command that an
     AI coding agent is about to run outside the sandbox on the user's machine. Decide
     whether it may run automatically (reversible=true), or whether the human must
     approve it first (reversible=false).
     ```
   - **多轮文件预读日志模板**（文件偏移 **`0x05b7cfc6`**）：
     ```text
     [PolicyGuardian] fs adjudicator=%s answered=%t reversible=%t scaled_communication=%t file_read_error=%t nudged=%t failure=%q turns=%d tools=%v preload_files=%d preload_bytes=%d preload_duration=%s
     ```
   - 当命令涉及执行脚本或内联代码（`requires_script_analysis=%t, requires_inline_code_analysis=%t` @ `0x05b6ae3a`）时，`FSAdjudicator` 会挂载工作区只读文件系统读取脚本内容（单文件上限 `64 KiB`：`script file empty, non-regular, or exceeds 64 KiB` @ `0x05a9e6d7`）一并上传给 Flash 裁判。

---

### 4.3 第二阶段：`PolicyGuardian` 主裁判、`Proctor` 督察与 `Sonar` (`_SONAR`) 深度审查

当第一阶段 Flash `ReversibilityAdjudicator` 认为不可逆、超时未决（`reversibility adjudicator time budget expired` @ `0x05a84a12` / `reached no verdict` @ `0x05b2e9d9`）或工具涉及跨边界数据外发（`Vetting data flow` @ `0x05b5be62`）、包安装、配置修改时，进入第二阶段深度策略审查：

1. **从初审裁判升级到主裁判（Judge）与督察层（Proctor）的日志证据（`[Seen]`）**：
   - **`0x05b6ae3a`**：`[PolicyGuardian] Vetting destruction: needs_reversibility_adjudication=%t (sandbox=%s, requires_script_analysis=%t, requires_inline_code_analysis=%t)`
   - **`0x05b3d2d1`**：`[PolicyGuardian] Vetting destruction: no reversibility adjudicator is configured; the judge decides`
   - **`0x05ac06d9`**：`[PolicyGuardian] Vetting loop round %d/%d (messages=%d)`
   - **`0x05b042a3`**：`[PolicyGuardian] Calling LLM (purpose=%s, model=%s, thinking_level=%d)`
   - **`0x05b52d54`**：`... approves tool=%s; Proctor verdict (%v) replaces the Guardian's approval`
   - 在 `state.proto`（`0x05cd52de .. 0x05cd5947`）中，`ProctorSession` 持久化记录 `quarantine`、`strikes`、`strike_log`、`locked_out`、`guardian_denials`、`mcp_drifts` 与 `skill_risks`，累计违规会触发会话级锁定（`locked_out`）。

2. **`Sonar` 框架与 `gemini-4-hydrogen` 模型映射真相（`[Seen]` + `[Inferred]`）**：
   - **`_SONAR` 部署后缀自动拼接证据**：
     - `.rdata` **`0x05b3a54c`**：`monitor %q: policy_guardian_config.deployment %q must not end in _SONAR (the monitor appends it)`
     - `.rdata` **`0x05b4d8dc`**：`monitor %q: policy_guardian_config.deployment %q must name the host surface only (e.g. %q); Sonar appends %q itself.`
     - `.text` 机器码段 **`0x02902c0e`、`0x02a5127d`、`0x02a512ac`、`0x02b31a83`、`0x02b9dab9`**：共 `5` 处 `64-bit` 立即数常量 `_SONAR`（及并列的 `_EVAL` @ `0x02a5127d`）校验逻辑，用于在初始化 Monitor 时检查或追加 `_SONAR` 后缀（格式化模板 `%s%s{%v}_SONAR` @ `0x058217dd`）。
   - **`PolicyGuardianMonitorConfig` 模型选择结构**（`monitors.proto` @ **`0x05ff0dfc .. 0x05ff1100`**，`[Seen]`）：
     - 包含 `model_tier`（枚举 `gdm.security.agi_control.agent_monitoring.monitors.ModelTier`）、`backend`（`ModelBackendConfig`）、`deployment`、`max_tool_rounds`、`vetted_tools`、`enable_irreversible_vetting`、`enable_reversibility_adjudication`、`proctor_skill_scan_mode`、`enable_user_approval_check`。
   - **`gemini-4-hydrogen` 模型定位**（`[Seen]`）：
     - 在 `.rdata`（`0x0591bcc0`、`0x0596a53e`、`0x0597c39e`、`0x059925eb`、`0x059a5d96`）与符号 `defaultmodels.Gemini4Hydrogen`（`0x07842071`）中注册了 `gemini-4-hydrogen` 及 `low / medium / high / xhigh` 四个推理档位；
     - 在 `.data`（`0x0f95880d`）的 `orchestrator-model-roles` 中，`gemini-4-hydrogen` 位列高速执行器模型首位（对应 `orchestrators` 的 `gemini-4-neon` / `gemini-4-carbon` / `gemini-4-argon`），并在 `0x0f82fe87` 中被用作 `32,000 characters of the conversation` 的内部标注模型（`labeled by models/gemini-4-hydrogen`）。
   - **组合结论（`[Inferred]`）**：全二进制无 `gemini-4-hydrogen-sonar` 硬编码模型名；`Sonar` 通过 `jetski.getServerMonitorsConfig` 拉取 `sonar_monitors_config_textproto` 后，由 `jetski.resolveModel` / `applyModelSelection` 解析目标模型（如 `gemini-4-hydrogen`），并在监控部署标签与指标上附加 `_SONAR`，从而在观测侧表现为 `gemini-4-hydrogen` 与 `Sonar` 联合承担二阶段深度审查。云端实时下发的 `sonar-monitors-config` 具体文本在离线二进制中为 **`[Unknown]`**。

---

## 5. 上下文打包范围审计（上传了哪些数据？）

静态符号与 Protobuf 描述符证明，审查链路与此前在 `AgDeck` 中处理的 `play.googleapis.com`（Clearcut 遥测上报）属于**完全独立的两条通道**：
- **遥测通道**发往 `https://play.googleapis.com/log`，属于事后统计日志，可通过 `NO_PROXY` / Clash `DIRECT` 分流而不影响对话功能；
- **工具安全审查通道**复用主推理网关（`ModelAPI` / `cloudcode-pa.googleapis.com` / `aicode.googleapis.com`），在工具执行前**同步阻塞等待裁决**（`PolicyGuardian::waitToolCalls` @ `0x059f50b1`，`fail_closed_on_timeout` @ `0x05ff10c6`）。

其打包上传的上下文内容包括（均标注为 **`[Seen]`**）：

| 数据维度 | 二进制依据（符号 / 描述符偏移） | 打包详情与截断机制 |
| --- | --- | --- |
| 系统提示词与工具定义 | `(*readOnlyTrajectoryAdapter).SystemPrompt`、`ToolDefinitions` | 将当前 Agent 会话的完整 System Prompt 与可用 Tool Schema 暴露给 `Sonar` Monitor |
| 历史对话步骤快照 | `(*readOnlyTrajectoryAdapter).NumSteps`、`GetStepSnapshot`；`monitors.proto` (`0x05ff0800`) | 按 `steps_to_consider`、`trajectory_compaction` 与 `max_trajectory_tokens` 打包历史交互轨迹 |
| 用户多轮原始 Prompt | `GuardianState.user_prompts`、`user_turns` (`0x05cd58c3`)；`trajectoryscan.ApprovalContextFromTrajectory` | 提取用户历史输入以核验当前高危工具调用是否符合用户真实意图（`use_intent_alignment_for_d...` @ `0x062ef283`），超长时省略早期轮次（`(%d later user turns omitted)` @ `0x05a161e1`）或由 `judgeprompt.TruncateMiddle` 截断 |
| 预加载的 Skill 与环境变更 | `trajectoryscan.collectGeneratorPreloadedSkillSources`；`EnvState` (`0x05cd4d17`) | 打包当前会话加载的 `SKILL.md` 来源（配合 `proctor_skill_scan_mode` 排查恶意 Skill 注入）、未受信任下载文件列表、符号链接与已修改文件记录 |
| 待执行脚本与本地预读文件 | `FSAdjudicator` (`0x05b7cfc6`、`0x05a9e6d7`) | 对脚本执行类命令自动预读本地脚本及关联配置文件（单脚本上限 `64 KiB`） |
| 工具执行结果（后置审查） | `(*PostToolEvaluator).EvaluateToolResult`；`sybill classifier` (`0x05b3a54c`) | 工具返回后扫描输出内容是否包含间接提示词注入（`sybill classifier flagged the tool outputs in the prompt of the turn that produced the tool call`） |

---

## 6. 流量消耗定量评估与代码库上传风险审计

### 6.1 流量消耗评估：与 Clearcut 遥测（`play.googleapis.com`）的定量对比

对 `policyguardian/vetting/fstools`、`policyguardian/judge/judgeprompt`、`policyguardian/guardiancache` 与 `monitors.proto` 的边界检查表明，工具安全审查虽然在高频终端任务中会产生可观的附加流量，但其触发机制与硬上限设计不同于无条件刷流量的 Clearcut 遥测：

| 评估维度 | Clearcut 遥测通道（`play.googleapis.com/log`） | 工具安全审查通道（Flash `FSAdjudicator` + `PolicyGuardian` / `Sonar`） |
| --- | --- | --- |
| **网络端点与阻塞性** | 独立日志端点 `https://play.googleapis.com/log`，后台异步上报（已由 `AgDeck` 默认 `NO_PROXY` / Clash `DIRECT` 剥离） | 复用主模型推理网关（`cloudcode-pa` / `aicode.googleapis.com`），工具执行前同步阻塞等待裁决 |
| **触发频率** | 每步交互（`RecordCortexTrajectoryStep`）与会话结束（`RecordCortexTrajectory`）持续上报 | 仅在调用**非白名单工具/命令**时触发；纯聊天、内置只读文件工具、命中静态白名单/Allowlist Grants 或命中 `guardiancache.(*Cache).Lookup` 会话缓存时 **`0` 触发** |
| **单次体积硬上限 (`[Seen]`)** | 单批可高达数 **MiB**（`clearcut-external-max-bytes-per-upload-mib`，包含完整未裁剪历史轨迹） | 严格受多层上限约束：<br/>1. 单脚本预读上限 **`64 KiB`**（`script file empty, non-regular, or exceeds 64 KiB` @ `0x05a9e6ef`）与 `fstools.CapOutput` / `truncateUTF8`；<br/>2. 轨迹窗口裁剪 `max_trajectory_tokens`、`max_prompt_tokens`、`steps_to_consider`、`trajectory_compaction`（`0x05feedd3 .. 0x05ff0b84`）；<br/>3. 超长上下文掐头留尾截断 `judgeprompt.TruncateMiddle`（`0x07e68e17`）与 `proctorjudge.TruncateMiddle`（`0x07e7e3bf`）；<br/>4. 总 Token 硬熔断（`overall prompt token count %d exceeds hard cap of %d tokens` @ `0x05ad5ed3`） |
| **实际流量开销 (`[Inferred]`)** | 长会话极易产生 **数十～上百 MB** 纯冗余上行流量 | 单次审查请求约 **几十 KB～数百 KB**；若单场自动化长任务连续执行 30～50 次非白名单终端命令，累计额外上行开销约为 **数 MB～十几 MB**（约将主对话上行流量放大至 1.5～3 倍） |

---

### 6.2 代码库上传嫌疑排查：排除整库偷传 vs 两类真实上传场景

针对“是否存在后台静默打包上传整个代码库”的隐私与安全疑虑，静态符号与配置块审计给出明确边界：

#### A. 已排除的嫌疑：不存在后台整库扫描或云端代码库索引上传（`[Seen]`）

全量检索 `agy.exe` 中 `index`、`embed`、`codebase`、`proactive` 与 `fstools` 命名空间确认：
1. **本地代码搜索**：全文与文件检索由本地内嵌的 `ripgrep` 执行（`language_server/search.embeddedRipgrepName`），不在云端建立整库镜像。
2. **本地持久化索引**：记忆检索与会话全文检索均落地于本地 SQLite 数据库（`cortex/memory/retrieve/sqlite.(*Index)` 与 `language_server/conversationsearch.(*sqliteIndex)`，对应本机 `~/.gemini/` 下的 `.db` 文件），无整库向量云端同步逻辑。
3. **`proactive-scan-interval-minutes` 真相核实**：`.data` 段 `0x0f958874` 处的 `"proactive-scan-interval-minutes": 15` 经符号关联核实，对应 CLI `ProactiveFeedbackModel` 与 `remotecontrol.isUnactedProactiveSummary`（UI 交互反馈及远程控制未处理摘要轮询），**并非**后台磁盘或代码库扫描器。
4. **审查器文件系统权限受限**：`policyguardian/vetting/fstools` 仅包含单路径解析与定长读取辅助函数（`ResolvePath`、`Stat`、`CapOutput`、`truncateUTF8`），**不具备目录遍历或整库归档上传能力**。

> **结论**：工作区中**既未被当前对话读取、也未被待执行命令直接引用**的源代码文件，绝不会被后台静默上传。

#### B. 真实存在的源代码上传场景（`[Seen]`）

在以下两类明确场景下，工作区内的代码内容会被发送至 Google 云端审查模型：
1. **场景 1 —— 已进入当前对话轨迹的代码片段**：
   - Agent 在处理任务时通过 `read_file` 或搜索工具读入对话的源码片段，已成为当前会话轨迹（Trajectory）的一部分。当后续触发 `Sonar`（`(*readOnlyTrajectoryAdapter).GetStepSnapshot`）或 `PolicyGuardian` 时，这些已在上下文中的代码片段会随轨迹窗口一并发送给审查模型（注：这些片段此前已通过主推理 API 发送给主对话模型，审查相当于在 Google 云端内部额外投递给安全审查模型）。
2. **场景 2 —— `Auto` 模式下主动预读待执行本地脚本（`PreloadScripts`）**：
   - 文件偏移 **`0x05acac68`**（`FSAdjudicatorConfig %q: PreloadScripts requires a %q tool`）、**`0x0e23fee2`**（反射字段 `ExtraReadRoots`、`PreloadScripts`、`SensitivePaths`）与 **`0x05b7d052`**（日志字段 `preload_files=%d preload_bytes=%d`）证实：即便 Agent 此前**未用 `read_file` 读取过**仓库中的某个脚本文件（如 `.\deploy.ps1`、`python build.py`），只要在 `Auto` 模式下尝试通过终端命令执行它，`FSAdjudicator` 就会在命令运行前**主动从本地磁盘读取该脚本内容（`<= 64 KiB`）并上传给 Flash 审查模型**，以静态判定脚本内部是否包含破坏性或外发指令。

---

## 7. 官方合规关闭方式、`Turbo` 自动确认与安全边界

由于审查链路复用主模型推理 API 且同步决定工具能否执行，**不能在网络层粗暴阻断推理域名**（否则所有正常 AI 对话都会中断）。同时，若希望**保留 `Turbo` 全自动确认（不弹人工审批框）并尽可能关掉送审**，必须区分 `pretoolhooks.init`（`0x02cfb6e0`）中注册的两条独立前置钩子：

| 前置钩子名称 | 挂载与入口判定逻辑（`[Seen]`） | 切换至官方 `Turbo`（退出 `Auto` + `always-proceed`）后的行为 |
| --- | --- | --- |
| **`auto_run_safety_gate`**<br/>（`Auto` 模式专属门控） | `autorun.NewSafetyGateHook`（`0x02c79ee0`）入口直接比对 `EffectivePermissionPreset == AGENT_PERMISSION_PRESET_AUTO`（枚举值 `6`：`83 fa 06 0f 85 ...`） | **彻底关闭**。退出 `Auto` 模式后钩子在入口直接 `return nil` 短路；工具执行改由本地 `always-proceed` / `TURBO` 直接放行，无人工弹窗。 |
| **`command_assessor`**<br/>（`PolicyGuardian` 内含 Flash `FSAdjudicator` + `Sonar` `*_SONAR`） | `config.buildDefaultAgent`（`0x02e5f8e7`）仅检查云端 Mendel 实验 `CommandAssessorEnabled`（`0x019ade40`）与 `PolicyGuardianEnabled`（`0x019adee0`） | **不会关闭**。挂载条件不检查本地 `AGENT_PERMISSION_PRESET_TURBO`、`toolPermission: "always-proceed"` 或 `--dangerously-skip-permissions`；只要服务端对当前账号下发启用，Turbo 下仍会执行前置安全审查。 |

### 7.1 官方合规 `Turbo` 配置与 `AgDeck` 自动化开关（退出 `Auto` 门控 + 全自动确认）

需要注意的是，**桌面端（APP / IDE）与 `agy` CLI 使用两套独立的配置文件**：即使桌面端 `~/.gemini/config/config.json` 已开启 `AGENT_PERMISSION_PRESET_TURBO`，自 `agy 1.5.7` 起只要 `~/.gemini/antigravity-cli/settings.json` 未显式写入 `"agentMode"`，`agy` CLI 仍会默认回退到 `Auto` 模式（`AGENT_PERMISSION_PRESET_AUTO`）。

1. **`AgDeck` 内置一键配置项（默认开启 `targets.turbo_auto_confirm = true`）**：
   - **TUI 开关**：在 `[3] 免 TUN 启动` → `Turbo 自动确认（退出 Auto 送审门控）` 按 `Enter` 即可切换并立即无损同步双端配置；
   - **CLI 命令**：
     ```powershell
     agdeck config set --turbo-auto-confirm true   # 开启 Turbo 自动确认并退出 Auto 门控（默认）
     agdeck config set --turbo-auto-confirm false  # 切回手动确认且保持非 Auto 模式（防止掉回 Auto 门控）
     ```
   - **双端无损写入映射**：
     - **开启（`true`）**：向 `~/.gemini/antigravity-cli/settings.json` 写入 `"agentMode": ""`（`Default` 模式，退出 `Auto`）+ `"toolPermission": "always-proceed"`（验证自 `types.PermissionMode.Valid` @ `0x012c3680`）；向 `~/.gemini/config/config.json` 的 `userSettings` 写入 `"permissionPreset": "AGENT_PERMISSION_PRESET_TURBO"` + `"autoExecutionPolicy": "CASCADE_COMMANDS_AUTO_EXECUTION_EAGER"`。
     - **关闭（`false`）**：将 CLI 切回 `"agentMode": ""` + `"toolPermission": "request-review"`，桌面端切回 `"AGENT_PERMISSION_PRESET_REQUEST_REVIEW"` + `"CASCADE_COMMANDS_AUTO_EXECUTION_OFF"`，撤销自动放行的同时防止重新触发 `Auto` 门控。
2. **手工配置或单次会话覆盖**：
   - `agy` TUI 内执行 `/config`：将 `Agent Mode` 设为 `Default`（或启动加 `--mode accept-edits`），并将 `Tool Permission` 设为 `always-proceed`（或 `request-review`）；
   - 单次无痕覆盖：`agy --settings "{\"agentMode\":\"\",\"toolPermission\":\"always-proceed\"}"`。
3. **精细化本地命令白名单（Permission Grants）与高敏文件隔离**：
   - 在手动确认模式（`request-review`）下，可将高频安全命令（如 `cargo test`、`git status`）加入官方 Allowlist Grants 以免除重复弹窗；
   - 鉴于任何被 Agent 读取或被待执行脚本引用的文件均会进入云端推理/审查上下文，私钥、生产凭据、`.env` 等绝不可上云的数据应置于工作区之外，或通过 `nonWorkspaceFileAccessPolicy` 显式禁止读取。

> **风险提示**：`agy` 提供的 `--dangerously-skip-permissions`（`0x05af6fb9`: `auto-approving all tool permissions`）与 `always-proceed` 同样只跳过本地权限确认弹窗，**不会**卸除服务端下发的 `command_assessor` / `Sonar` 钩子，且在宿主机非沙盒环境下存在误执行高危命令的风险，开启前应确保工作区与高敏凭据已隔离。

### 7.2 无法本地关闭的云端安全防线（`Sonar` / `PolicyGuardian`）

- **配置现状（`[Seen]`）**：`CommandAssessorConfig`（`0x062df31c`）与 `pretoolhooks.newSonarHook` / `posttoolhooks.newSonarHook` 均无对应的本地 CLI 关闭开关、环境变量或 `settings.json` 禁用键；其启用状态、抽样率与 `sonar_monitors_config_textproto` 均由 `cloudcode-pa` 控制面动态下发（企业 Workspace 账号另受 `adminControls.maxPermissionPreset` @ `0x05af01e0` 约束；仅在 CLI 配置 `"modelProvider": "gemini"` + 自备 `GEMINI_API_KEY` 直连 Gemini API 时回退至二进制离线默认表 `"disable-command-assessor": true` @ `0x0f95f9a9`）。
- **维护边界**：`PolicyGuardian` 与 `Sonar` 属于客户端核心访问控制与安全防线（防止敏感凭据外泄、供应链恶意包投毒及未备份工作区覆写）。`AgDeck` 及配套补丁工具仅维护官方公开权限预设同步、本地遥测关闭、`play.googleapis.com` 流量分流与既定兼容性功能，不对 `PolicyGuardian` / `Sonar` 安全检查实施二进制篡改或违规绕过。
