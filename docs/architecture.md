# 倚天剑 · 架构与分层

> 当前版本：1.3.12 · 分层决策状态：Accepted（见 §8、§9）

本文记录 1.1.2 分层解耦后的系统边界、模块职责、依赖方向与仍存债务。约束由
`tools/arch_check.py` 在 CI `quality gates` 中自动校验；决策记录见
§9 分层决策记录。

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
| `server/bootstrap.py` | L2 | F11 构建模板 / token 现构建编排 | 只调用现有 builder，不改载荷协议 |
| `server/term.py` | L2 | F4 交互式终端管理器 / 回放环 / 事件发布 | 复用 MSG_STREAM，仅 TCP/relay |
| `server/xfer.py` | L2 | F5 分块传输（get 落 loot / put 上传 / gzip / ack / 续传） | 复用 MSG_STREAM，仅 TCP/relay |
| `server/updates.py` | L2 | F1 热更新 manifest 签名 / 票据 / 状态 | HKDF+HMAC，复用 MSG_CONTROL/MSG_EVENT |
| `server/adaptive.py` | L2 | F7 环境画像分类与对抗建议规则引擎 | 纯函数 + 注册接线，不新增协议消息 |
| `server/desk.py` | L2 | F8 实时桌面 DeskSession / JPEG 帧广播 / 输入控制 | 复用 MSG_STREAM，仅 TCP/relay |
| `listeners/relay.py`（F6） | L1 | 多跳 relay 深度/跳数/父容量/环检测 | RelayPipe 新建会话时校验 |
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

## 8. 决策记录 · ADR 0001 密码学迁移（Accepted）

- 状态：**已采纳并落地**（2026-12-26 业主批准 D1–D3；1.0.6 完成三端 v4 编码）
- 日期：2026-12-25（1.0.2）；2026-12-26 增补 1.0.4 决策记录；2026-12-26 标记 Accepted（1.0.6 实现）
- 对应任务书：P0-1

> **实现记录（1.0.6）**：D1 保持 .NET Framework 4.0 + Windows CNG BCrypt P/Invoke；
> D2 标准套件 0x02 = ECDH P-256 + HKDF-SHA256 + AES-256-GCM；D3 protocol v4 字段与 legacy
> 并存（v2/v3 继续可用，新载荷默认 v4）。线格式：HELLO/ACK 各 117 字节，格式与密钥派生
> 见 CHANGELOG 1.0.6 与 `tests/test_protocol_v4.py`。以下决策记录保留作历史记录。

### 背景

任务书要求淘汰自研密码学，迁到平台标准库。核对 1.0.1 代码后的实际情况：

1. `yitian/common/purecrypto.py` **不是自创算法**：X25519（RFC 7748）、
   ChaCha20-Poly1305（RFC 8439）、HKDF-SHA256（RFC 5869），并且
   `tests/test_crypto.py` 有 RFC 向量。真正的风险是「纯 Python / C# / Java
   三份独立实现」带来的正确性维护、侧信道与性能，而不是算法未知。
2. 三端当前线格式相同：X25519 临时+静态两重 DH + PSK 绑定 HKDF →
   ChaCha20-Poly1305，nonce = 方向 IV(4) ‖ 单调序号(8)。
3. 存量节点在线：线上仍有 `1.0.0-cs`（v2 HELLO，无 `host_uid`）和 1.0.1
   （v3）载荷。**不能直接改线格式**，否则老载荷全部失联。
4. 平台能力边界：
   - Python 标准库没有 AEAD / X25519（只有 TLS via `ssl`、hashlib、hmac）。
   - C# 轨目标是 .NET Framework 4.0（Win10/11 自带 `csc.exe`），BCL 没有
     `AesGcm` / `ChaCha20Poly1305` / 原生 HKDF。
   - Android 轨 API 21+ 有 `AES/GCM/NoPadding`；`ChaCha20-Poly1305` 要 API 28。

### 决策：1.0.2 先做「不改线格式」的一步

- `purecrypto.py` 增加可选标准后端：装到 `cryptography`（OpenSSL 绑定）时，
  模块导入自动把 `x25519` / `x25519_base` / `aead_seal` / `aead_open` 换成
  标准库实现；HKDF/HMAC/SHA-256 本来就走 `hashlib`/`hmac`。
- 环境变量 `YJ_CRYPTO_BACKEND=auto|pure|standard` 控制；默认 `auto`。
- 纯实现保留为零依赖兜底（Linux 单文件载荷在没装 `cryptography` 的目标机上
  仍可运行）与测试对照基线。
- `tests/test_crypto_backend.py` 随机对照两套后端的 X25519 派生/ECDH 与
  AEAD 输出（含空明文、15/16/17 字节边界、4KB 载荷），并验证篡改拒绝。
- 启动日志打印当前后端；部署时在服务端安装 `cryptography` 并设
  `YJ_CRYPTO_BACKEND=standard` 时，如果库缺失会启动即报错。

结果：协议版本未变，1.0.0 / 1.0.1 载荷、C# / Java / Python 三端可继续混跑；
服务端与「装了 cryptography 的 Linux 载荷」用上 OpenSSL 的 X25519 与
ChaCha20-Poly1305。

### 尚未完成（不能靠改一个文件解决的部分）

1. C# 轨替换为标准原语：需要先决定目标框架——升级到 .NET 8 单文件发布
   （体积、免安装运行时、csc 构建链全变）或在 .NET Framework 4.0 下 P/Invoke
   Windows CNG（`BCrypt` AES-GCM / ChaCha20-Poly1305，Windows 10+ 才有
   ChaCha20）。这是产品取舍，不是纯重构。
2. Android 轨切换：API 21+ 可切 AES-256-GCM，但需要线格式新套件与协商。
3. 协议套件协商（路线 B）：新协议版本（如 v4 HELLO 尾部追加 suite id），
   服务端双栈解析并按套件选解密器，记录旧套件流量，设定下线窗口；然后才能
   让三端在同一条连接上统一走标准 AEAD。
4. 彻底删除 `purecrypto` 自研数学实现：必须等 1–3 完成且存量载荷全部淘汰。

### 红线（后续批次继续遵守）

- 同一密钥下 nonce 绝对唯一：方向 IV + 单调序号，序号在 AEAD 认证范围内。
- 双向密钥分离；PSK 必须进入 KDF；所有密钥/Tag/口令比较用恒定时间函数。
- 协议头关键字段（版本、方向、序号）绑定进 AAD；解密失败统一泛化错误。
- 任何套件升级都不得静默降级：服务端记录并最终拒绝旧套件。

### 参考

- 任务书第三部分：路线 A（自研协议层 + 标准原语）为终态，路线 B 为存量过渡。
- 本仓库 `tests/test_crypto.py`（RFC 向量）、`tests/test_crypto_backend.py`（后端对照）。

---

# 1.0.4 决策记录（已采纳；对应任务书 P0-1）

> 业主已明确「旧载荷不要也罢」：v2/v3 存量兼容可以设定明确的短过渡窗口，
> 不再作为永久约束；但 1.0.x 版本内仍保持 v2/v3 可用（避免 1.0.3 线上载荷
> 立刻失效），破坏性切换只进入 1.0.6 / 2.0.0。

### 已采纳的三项决策（D1–D3）

### D1 · Windows C# 轨目标框架

| 选项 | 做法 | 代价 | 结论 |
|---|---|---|---|
| **W-A（推荐）** | 保持 `.NET Framework 4.0` 目标；新密码套件通过 Windows CNG `BCrypt` P/Invoke 调用系统 AES-256-GCM（`BCRYPT_CHAIN_MODE_GCM`）与 ECDH P-256 | 需要 P/Invoke 胶水代码（约 150~250 行）；新套件要求 Win10 1709+（更老系统自动拒绝 v4、保留 legacy 套件或淘汰） | **推荐**：载荷体积维持百 KB 级、Win7/10/11 兼容与现有 csc 构建链不变 |
| W-B | 迁移到 .NET 8 单文件自包含或 framework-dependent | 自包含体积 60MB+；framework-dependent 要求目标装 .NET 8 Desktop Runtime；构建链改为 dotnet SDK | 仅在业主接受体积/运行时依赖时选；与「小体积载荷」定位冲突 |

**建议决议：W-A。**

### D2 · 标准套件（protocol v4 / `crypto_suite = 0x02`）的算法组合

推荐 **ECDH P-256（双重：临时-临时 + 临时-静态）+ HKDF-SHA256 + AES-256-GCM**，
保留现有握手状态机与 PSK 绑定方式（PSK 进 IKM、transcript HMAC 不变）：

- Android API 21+ 的 JCA 自带 `KeyAgreement("ECDH")` 与 `AES/GCM/NoPadding`；
  X25519 在 Android JCA 要 API 31+，ChaCha20-Poly1305 要 API 28+，都不满足
  「Android 5.0+」的既定目标；P-256 + AES-GCM 是唯一三端平台库都原生覆盖的组合。
- Windows CNG 原生支持 P-256 ECDH 与 AES-GCM（Win7+ SP1 + 平台更新即可）；
  Python 端 `cryptography` 原生支持（服务端 / Linux 载荷）。
- 服务端保留原 X25519 静态私钥服务 v2/v3（legacy suite `0x01`）；v4 另生成/
  配置 P-256 静态密钥（`server_p256.key`），两套密钥并存直到 legacy 下线。
- 原先手写的 X25519 / ChaCha20-Poly1305 只在 legacy 套件保留；legacy 关闭开关
  建议 `YJ_LEGACY_PROTOCOL=0`（默认开，1.0.6 起可关，2.0.0 删除）。

### D3 · 协议 v4 字段与过渡窗口（写入 `spec/protocol.json` 的下一版清单）

1. `protocol_version_suite = 4`；
2. `crypto_suite` 标识：`0x01 = legacy_x25519_chacha20`、
   `0x02 = standard_p256_aes256gcm`；
3. v4 `HELLO`：沿用 v3 布局（MAGIC 2 + ver 1 + 客户临时公钥 32 + c_nonce 16 +
   build_id 16 + host_uid 16），尾部追加 **suite_id 1 字节**（总长 84）；
   若 P-256 压缩公钥 33 字节则另立 `hello_len_v4`，由 spec 显式声明；
4. `ACK`：回显 ver + suite（新长度由 spec 声明），proof 仍为 HMAC(psk, transcript)；
5. `MAX_FRAME / 回放窗口 / 乱序窗口 / 消息类型 / 任务状态` 不变；
6. 服务端日志对所有 legacy suite 连接打 `legacy_crypto=true` 字段并计数
   （结构化日志已具备），达到下线日期或开关关闭后直接拒绝 v2/v3；
7. 过渡窗口建议：v4 上线后保留 legacy 一个次版本（约 4 周）→ 1.1.x 默认关
   legacy（可由配置临时打开）→ 2.0.0 删除 legacy 代码与 `purecrypto` 手写原语。

### 进入 P0-1 编码阶段的准入条件（DoD）

- [x] 业主对 D1（W-A / W-B）、D2（P-256 + AES-256-GCM）、D3（v4 字段与窗口）已确认；
- [ ] `spec/protocol.json` 增加 suite 字段并重新生成三端常量（P1-4 链路已就绪）；
- [ ] `tests/test_protocol_vectors.py` 的 Java / C# 向量对拍扩展到 v4 套件；
- [ ] 服务端双栈（legacy + v4）与 legacy 关闭开关的回归用例先行合入；
- [ ] 新套件三端互操作测试通过后，才允许改 `YjCrypto.cs` / `Crypto.java` /
      `purecrypto.py` 的实现路径。

> 本 1.0.4 批**不修改** `YjCrypto.cs`、`Crypto.java`、`purecrypto.py` 与线上
> 字节格式；本 ADR 状态为 Accepted（1.0.6 三端落地，1.0.9 完成口径收口）。

## 9. 决策记录 · ADR 0002 分层解耦（Accepted）

- 状态：Accepted
- 日期：2026-12-26
- 相关：`docs/architecture.md`、`tools/arch_check.py`、`tests/test_architecture.py`

### 背景

1.1.1 完成多轮巨石拆分后，出现三类结构问题：

1. `implant/agent.py` 既是门面又定义 `CHUNK/READ_TIMEOUT/cfg_int/_render_help`，
   `transports/executor/agent_core` 反向 import 它，形成 `agent ↔ agent_core ↔ executor ↔ transports`
   四模块加载期循环（靠底部 import 侥幸可运行，但直接 import 子模块会半初始化失败）。
2. `ops.py` 同时承担共享状态、`persist()` 编排与兼容门面，与 `ops_win/ops_linux/ops_lifecycle/
   ops_hide/ops_spread` 形成 6 模块循环。
3. `cs_builder` 与 `cs_packer` 互相 import（加壳器反向引用构建器里的 `find_csc/find_refs`）。

同时缺少自动化的依赖方向约束，拆分容易再次退化为网状依赖。

### 决策

1. **四层结构**：L1 内核 `yitian.common` → L2 域服务（`server` 域模块 + `implant` 运行时/执行器/ops
   实现）→ L3 入口适配（`server.api/*`、`server.cli*`、`implant.agent`/`agent_core`）→ L4 客户端/控制台。
   依赖只允许向下，同层仅单向。
2. **拆环**：
   - 新增 `implant/runtime.py`，放共享常量/帮助文本；`agent.py` 变薄门面（113 行）。
   - 新增 `implant/ops_common.py`（共享状态/辅助，叶子）、`implant/ops_persist.py`（安装编排）；
     `ops.py` 仅兼容导出（31 行）；子模块只依赖 `ops_common` 或单向依赖。
   - 新增 `server/cs_toolchain.py`（csc/mcs、引用程序集发现）；`cs_builder` 与 `cs_packer` 都只依赖它。
3. **允许的延迟 import**：函数内 import 不参与加载期依赖图，可作为拆环手段（如 `protocol_v4` 取
   `ProtocolError`、`ops_lifecycle.repair_missing` 取 `persist`）。
4. **自动门禁**：`tools/arch_check.py` 校验 R1–R5（见 `docs/architecture.md`），并接入 CI `quality gates`；
   `tests/test_architecture.py` 既验证当前代码通过，也验证循环检测器能识别合成环。

### 后果

- 正向：模块级依赖图无环（80 模块，0 环）；植入体子模块可独立 import/单测；CLI/API 入口层可独立演进；
  `agent.py`/`ops.py` 成为可读的门面，职责边界清晰；架构回退会在 CI 直接失败。
- 代价/约束：新增模块需遵守层规则；`api`/`cli` 之外的 server 模块不能 import API；新增共享代码应放到
  所属层的公共模块（如 `implant/runtime.py`、`ops_common.py`、`cs_toolchain.py`），不要塞回门面。
- 未在本次解决：`TeamServer` 编排中心化、API 直接 import 域模块、`config.py` 混合 Config/BuildSpec、
  `protocol_v4` 延迟取异常类型、C# `Executor` 六 partial 体量、控制台经典脚本全局共享——列入
  `docs/architecture.md` §6 债务清单，后续迭代处理。
