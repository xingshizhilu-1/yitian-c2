# 倚天剑 · 架构与分层（1.1.2）

本文记录 1.1.2 分层解耦后的系统边界、模块职责、依赖方向与仍存债务。约束由
`tools/arch_check.py` 在 CI `quality gates` 中自动校验；决策记录见
[ADR 0002](adr/0002-layering.md)。

## 1. 分层总览

```
┌──────────────────────────── L4 客户端 / 交互层 ────────────────────────────┐
│ console.html + console-*.js + console.css（浏览器控制台）                    │
│ tools/（运维/构建/发布 CLI）   tests/（32 套件）   docs/                    │
└───────────────▲────────────────────────────────────────────▲──────────────┘
                │ HTTP/WS/JSON                                │ 同机 CLI/构建
┌───────────────┴──────────────── L3 适配层（入口） ───────────┴──────────────┐
│ server/api/*（HTTP Handler + Mixin 路由 + WS + 分享票据 + 限速）             │
│ server/cli.py · cli_commands.py · cli_common.py（命令行入口）                │
│ implant/agent.py（薄门面 + main） · implant/agent_core.py（Agent 主循环）    │
└───────────────▲────────────────────────────────────────────▲──────────────┘
                │ 只向下调用域服务                             │
┌───────────────┴──────────── L2 域服务层 ────────────────────┴──────────────┐
│ server: core.TeamServer(编排) · registry/store · listeners/*（Tcp/Http/Dns/ │
│         Relay） · transfer · delivery/* · cs_builder/cs_packer/cs_toolchain/│
│         linux_builder/android_builder · plugins + pack_defs/*               │
│ implant: runtime（共享常量/帮助） · transports · executor · identity ·      │
│          ops.py（门面）+ ops_common/ops_persist/ops_win/ops_linux/         │
│          ops_lifecycle/ops_hide/ops_spread · post.py（能力包/后渗透）       │
└───────────────▲────────────────────────────────────────────▲──────────────┘
                │ 仅依赖内核                                │
┌───────────────┴──────────────── L1 内核 / 协议层 ───────────┴──────────────┐
│ yitian.common: protocol_gen（SSOT 生成） · codec · purecrypto（可选        │
│   cryptography 后端） · protocol_v4（P-256+HKDF+AES-GCM） · protocol        │
│   （握手/通道/信封/会话 ID） · config（Config/BuildSpec/validate_config）   │
│   · sizes（构建体量记录）                                                   │
└──────────────────────────────────────────────────────────────────────────┘
```

依赖方向严格向下：**L4 → L3 → L2 → L1**；同层内只允许单向（如 `api/*` 可复用
`api/common`，`delivery/*` 可复用 `delivery/common`、`delivery/iso`）。

## 2. 依赖规则（CI 自动门禁）

`tools/arch_check.py` 只分析**模块顶层（加载期）import**，函数内延迟 import 是
被允许的拆环手段（例如 `protocol_v4` 在函数内取 `protocol.ProtocolError`）。

| # | 规则 | 原因 |
|---|---|---|
| R1 | `yitian.common.*` 不得 import `yitian.server.*` / `yitian.implant.*` | 内核对上层零反向依赖，可单独复用/测试 |
| R2 | `yitian.implant.*` 不得 import `yitian.server.*` | 植入体单独打包进 `.pyz`/C#/APK，不能带服务端代码 |
| R3 | `server` 域层模块（非 `api.*`/`cli*`）不得 import `server.api.*` | API/CLI 是入口适配层，域层不反向依赖入口 |
| R4 | implant 子模块（除 `agent.py` 门面）不得 import `yitian.implant.agent` | 防止门面成为循环中心 |
| R5 | 模块级 import 图不得有环（SCC > 1） | 保证直接 import 任意子模块不会半初始化 |

`api.*` 与 `cli*` 同属入口适配层，CLI 复用 `api` 客户端（`cli_common.ApiClient`）是被允许的
入口层内部依赖。

## 3. 模块地图（Python 侧）

| 模块 | 层 | 职责 | 关键约束 |
|---|---|---|---|
| `common/protocol_gen.py` | L1 | 由 `spec/protocol.json` 生成的常量 | 不手改，只由 `tools/codegen/gen_protocol.py` 生成 |
| `common/codec.py` | L1 | 二进制编解码基础 | 纯标准库 |
| `common/purecrypto.py` | L1 | X25519 / ChaCha20-Poly1305 / HKDF（纯实现 + 可选 cryptography 后端） | 字节级兼容 |
| `common/protocol_v4.py` | L1 | P-256 ECDH + HKDF-SHA256 + AES-256-GCM 通道与握手 | 需要 cryptography；函数内才取 protocol 异常类型 |
| `common/protocol.py` | L1 | v2/v3 握手 + v4 转接、SecureChannel、信封、会话 ID、FrameReader | 对外暴露统一 `Handshake` API |
| `common/config.py` | L1 | 运行配置 `Config`、构建规格 `BuildSpec`、`validate_config` | 纯标准库 |
| `implant/runtime.py` | L2 | `CHUNK/READ_TIMEOUT/cfg_int/_render_help/HELP_TEXT` | 不 import 任何 implant 子模块（1.1.2 新增） |
| `implant/transports.py` | L2 | TCP/HTTP/DNS 传输 + 握手接线 | 依赖 runtime/identity/common |
| `implant/executor.py` | L2 | 命令执行器 `Executor`（shell/文件/持久化/流） | 依赖 runtime/identity/ops 门面 |
| `implant/identity.py` | L2 | 主机指纹/host_uid、单实例锁、驻留辅助 | 依赖 common/ops 门面 |
| `implant/ops_common.py` | L2 | 持久化标记、`_run/_mark/_self_paths` 等共享状态与辅助 | 叶子模块，不 import 其它 ops_*（1.1.2 新增） |
| `implant/ops_persist.py` | L2 | `persist()` 安装编排（Windows/Unix 分派） | 依赖 ops_common/ops_win/ops_linux（1.1.2 新增） |
| `implant/ops_win.py` / `ops_linux.py` / `ops_lifecycle.py` / `ops_hide.py` / `ops_spread.py` | L2 | 各平台持久化/体检/隐藏/传播实现 | 只依赖 ops_common 与个别同层单向依赖 |
| `implant/ops.py` | L2 | 兼容门面：重导出全部 ops_* 符号 | 不承载实现（1.1.2 起 31 行） |
| `implant/agent.py` | L3 | 薄门面 + `main()` 入口 | 只做导入/导出，不承载逻辑（113 行） |
| `implant/agent_core.py` | L3 | `Agent` 主循环（会话/beacon/流/任务处理） | 依赖 runtime/executor/identity/transports |
| `server/core.py` | L2 | `TeamServer` 编排：密钥、build 注册、accept_hello、任务/信封分派 | 域层 |
| `server/registry.py` / `store.py` | L2 | 会话表/任务表/SQLite 存储 | 域层数据 |
| `server/listeners/*` | L2 | TCP/HTTP/DNS/P2P 传输监听器 | 只通过 `TeamServer` 公共方法交互 |
| `server/transfer.py` | L2 | 文件拉取/推送/收集 | 域服务 |
| `server/delivery/*` | L2 | 19 种投递外壳生成（`KINDS/GROUPS/deliver`） | 包内按 common/iso/docs/scripts 分模块 |
| `server/cs_toolchain.py` | L2 | 定位 csc/mcs 与官方引用程序集 | 无反向依赖（1.1.2 新增，拆环） |
| `server/cs_builder.py` / `cs_packer.py` | L2 | C# 载荷生成 / 壳再编译 | 均依赖 cs_toolchain，互不 import |
| `server/linux_builder.py` / `android_builder.py` | L2 | Python `.pyz` 与 APK 构建 | 域服务 |
| `server/plugins.py` + `pack_defs/*` | L2 | 能力包目录与植入体源码数据（7 个包） | 数据与逻辑分离 |
| `server/api/*` | L3 | `OperatorAPI` 组合各 Mixin（访问日志/分享/限速/路由）；HTTP Handler、WS、控制台资源下发、各资源路由 | 只向下调用域层；路由实现可按领域再拆文件 |
| `server/cli*.py` | L3 | argparse 入口、子命令、HTTP 客户端 | 可复用 api 客户端 |
| `server/console-*.js` / `console.html` / `console.css` | L4 | 浏览器控制台（五段脚本按序加载，经典脚本共享全局） | 资源表在 `api/console_assets.py` 维护 |

C# 植入体侧：`YjAgent.cs`/`YjTransport.cs`/`YjUtil.cs`/`YjProgram.cs`、`YjExecutor*.cs`（6 个 partial）、
`YjEvasion*.cs`（含 `Part2` partial）、`YjProto.cs`/`YjCrypto*.cs` 等；Java 侧 `Proto.java`/`Crypto*.java`/
传输类。三端协议常量均由 SSOT 生成。

## 4. 关键调用链

### 4.1 载荷握手与上线（v4）
1. 服务端 `TeamServer.__init__` 加载/生成 X25519 静态密钥与 P-256 静态密钥（`server_p256.key`）；
2. 构建器把 `server_pub`（X25519）、`server_p256_pub`、`build_id`、`build_token` 写进载荷配置；
3. 植入体 `transports` 取配置 → `common.protocol.Handshake.client_hello`（有 p256 公钥走 v4）→
   监听器 `read_hello`（按版本长度）→ `TeamServer.accept_hello` → `Handshake.server_ack` 派生通道；
4. 首帧解封成功后 `Session.pending_channel → channel` 升级为正式会话。

### 4.2 管理面请求
`console` → Cloudflare/Caddy → `OperatorAPI.Handler.dispatch`（安全头/CORS/限速/鉴权/访问日志）
→ `RouterMixin._route` → 领域 Mixin（`Core/Task/Build/File/Env/V2/Share/Socks`）→ 域服务
（`transfer/delivery/builder/core.registry/store`）；错误统一为 `{error,error_code,trace_id}`。

### 4.3 任务下发
API `POST /api/task` → `TeamServer.create_task` → store 入队 → 植入体轮询 `MSG_POLL`
（TCP 长连接或 HTTP/DNS beacon）→ `Agent._exec_task` → `Executor.run(cmd)`（能力包可
`exec` 注入 `COMMANDS`）→ `MSG_RESULT` 回传 → 更新任务状态并唤醒等待者。

### 4.4 投递文件生成
`delivery.deliver(exe, out_dir, kind)` → `__init__._GEN` 分发 → `iso.py/docs.py/scripts.py`
各自的 `_gen_*`（共享 `common.py` 的 `_write/_b64wrap/_lnk` 等工具）→ 返回 artifact 元数据。

### 4.5 能力包
`server/plugins.py` 目录 + `pack_defs/*.py` 源码字符串 → `plugins.packed(name)` lzma 压缩 →
`POST /api/extend` 下发 → 植入体 `Executor._cmd_extend` 解压、compile、exec 到独立命名空间，
注册 `_cmd_<name>`；卸载时回收命名空间。

## 5. 1.1.2 解耦动作（已落地）

| 之前 | 现在 | 效果 |
|---|---|---|
| `transports/executor/agent_core` 反向 `import .agent`，与 `agent` 形成 4 模块环 | 抽出 `implant/runtime.py`；子模块改依赖 runtime | `agent.py` 1873→113 行；可直接 import 子模块无半初始化 |
| `ops.py` 既放共享状态又放 `persist` 又做门面，与 5 个 `ops_*` 互相 import 成 6 模块环 | 抽出 `ops_common.py`（叶子）+ `ops_persist.py`（编排）；`ops.py` 变纯门面（31 行）；子模块只依赖 common/单向 | ops 依赖图无环；职责清晰（状态/编排/平台实现/门面） |
| `cs_builder` ↔ `cs_packer` 互相 import（加壳器反向依赖构建器） | 抽出 `cs_toolchain.py`（csc/mcs、引用程序集定位） | 两模块只依赖工具链发现，无环 |
| 复杂度热点 `unpersist`/`DnsListener._handle`/`_route_files` | 拆为小函数 + `routes_files_upload.py` mixin | 存量热点 33→31；主方法可读性/可测性提升 |
| 无自动架构门禁 | 新增 `tools/arch_check.py` + `tests/test_architecture.py` + CI 步骤 | R1–R5 违规/模块级循环直接红 |

当前基线：**80 个模块、0 个模块级循环、arch check OK**。

## 6. 仍存架构债务（按优先级）

1. **`TeamServer` 仍是域内编排中心**：密钥管理、build 注册、握手、任务分派、文件/流集中一处。
   后续可拆为 `KeyStore` / `BuildRegistry` / `HandshakeService` / `TaskService`，listeners 只依赖接口。
2. **API 路由直接调用域模块**：`routes_builds`/`routes_files`/`routes_v2` 在 handler 内 import
   builder/transfer/delivery；后续引入 service 层（`api → services → domain`）便于替换与单测。
3. **`common/config.py` 混合 Config / BuildSpec / 校验**：可拆 `buildspec.py`、`validate.py`；
   当前保持兼容导出，暂未动。
4. **`protocol_v4` 在函数内延迟 import `protocol.ProtocolError`**：为避免 common 内环的有意妥协；
   后续可把异常类型下沉到 `common/errors.py` 后去掉延迟 import。
5. **C# `Executor` 仍是 6 个 partial（约 2,700 行）**，`YjEvasionMemory/Deep/Cred` 各拆两文件但单文件仍
   550–980 行；进一步按命令族拆文件需配套 C# 侧测试（当前靠 csc 编译 + E2E 冒烟兜底）。
6. **控制台 JS 五段仍共享顶层全局**（经典脚本），无模块系统/TS；后续可迁 ESM 或引入 bundler 与
   eslint，JS 静态门禁目前是 `node --check` + 资源表一致性。
7. **`listeners` 直接访问 `TeamServer` 内部属性**（registry/store/accept_hello）；接口稳定后再抽 Protocol。

## 7. 如何验证

```powershell
python tools\arch_check.py          # 分层方向 + 模块级循环（CI quality gates 同样执行）
python tools\quality_gate.py        # 圈复杂度/大文件棘轮 + 版本口径
python tests\helpers\runall.py      # 32 套件（含 test_architecture）
```
