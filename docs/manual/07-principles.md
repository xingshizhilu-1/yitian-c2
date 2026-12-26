> 所属：[完整使用手册](../manual.md) · 章节：原理（协议栈、sid、任务状态机、零依赖、结构、tools、v4、日志、安全边界）

# 第七部分 · 原理

## 7.1 协议栈

```
┌─────────────────────────────────────────┐
│ 应用层   信封 {"t":类型,"id":任务号,"b":负载}  │
├─────────────────────────────────────────┤
│ 加密层   ChaCha20-Poly1305 AEAD          │
│          每条消息独立 nonce，防重放         │
├─────────────────────────────────────────┤
│ 密钥层   X25519 两重 DH + PSK 绑定 HKDF    │
│          每次连接重新协商，前向保密          │
├─────────────────────────────────────────┤
│ 分帧层   长度前缀 + FrameReader            │
│          处理粘包/半包                    │
├─────────────────────────────────────────┤
│ 传输层   TCP / HTTP / HTTPS / DNS / relay │
└─────────────────────────────────────────┘
```

握手是两重 DH 加一层 PSK 绑定：

- 第一重 EE：客户端临时密钥 × 服务端临时密钥，给出前向保密
- 第二重 ES：客户端临时密钥 × 服务端静态密钥，绑定到这台服务端
- ACK 里带 `HMAC(psk, transcript)`，植入体据此确认对面是真服务端
- 会话密钥的 IKM 是 `e1 ‖ e2 ‖ psk`，psk 必须参与 KDF

最后一条是 v2 修的缺口。v1 的 `ikm = e1 ‖ e2` 两项都是公开信息：
`build_id` 在 HELLO 里明文，`e1` 用的服务端临时公钥在 ACK 里，
`e2` 用的服务端静态公钥本来就分发给每个载荷。抓到一次 HELLO 的人可以
自己算出一份同款密钥材料，而服务端接受 HELLO 的条件只是 build_id 已登记，
于是能冒充植入体、顶替在线会话的 `channel`、注入任务、伪造结果。
psk 拌进 IKM 后，没有 `build_token` 算不出会话密钥。

不用 TLS 的原因：ClientHello 指纹特征太强，且需要证书（自签被拦，真证书要域名）。
自研协议跑在 TLS 之下，流量特征就是随机字节；配合 HTTP 传输才有正常网页流量的外形。

### HELLO 的两种长度

`HELLO` 尾部是 `build_id`，1.0.1 起再追加 `host_uid`，所以有两种长度：

| 版本 | 长度 | 结构 |
|---|---|---|
| v2 | 67 | `MAGIC(2) \| ver(1) \| c_eph_pub(32) \| c_nonce(16) \| build_id(16)` |
| v3 | 83 | 同上 + `host_uid(16)` |

服务端先读 3 字节，看第 3 字节的版本号决定后面还要读多少，所以两种载荷
可以混跑。`ACK` 长度不变（83），但里面的版本号回显 `HELLO` 的版本，
植入体据此知道该用哪份 transcript 校验 `HMAC`——写死 `v2` 会让 v3 载荷
验签失败，而这个失败看起来和「PSK 不对」一模一样，很难查。

`host_uid` 必须放在握手层，不能挪到 `REGISTER`。TCP 的会话复用决策发生在
握手之后、`REGISTER` 之前：同 NAT 两台机器 IP 相同，第二条连接进来时
服务端还没看到 `REGISTER`，只能按 IP 判成同一台，把第一台的 `channel`
顶掉。等 `REGISTER` 带着 `host_uid` 到了，第一台已经掉线了，救不回来。

## 7.2 会话 ID 确定性派生

HTTP 轮询模式下，植入体第一次请求时服务端还没有握手状态，不知道它是谁。

做法：确定性派生，三档按信息量递进。

| 档 | 派生式 | 什么时候用 |
|---|---|---|
| 1 | `SHA256("yj-sid" \| build_id)[:16]` | 只有 `build_id`，最老的路子 |
| 2 | `SHA256("yj-sid2" \| build_id \| ip)[:16]` | 有 `build_id` 和 IP，同 build 不同机器能分开 |
| 3 | `SHA256("yj-sid3" \| build_id \| host_uid)[:16]` | 有 `host_uid`，1.0.1 起 HTTP / DNS 的 v3 载荷握手与建会话都用这一档 |

三档的好处是：

- 服务端重启后，同一份载荷重连还是同一个会话 ID
- 多个 HTTP 请求并发到达时不会创建多个会话
- 植入体自己在请求头里带 `X-Yj-Session`，服务端可以直接索引
- 同一出口 IP 后面几台机器（NAT、公司网关、云主机跳板）能各自分开，
  第 2 档在这种情况下会撞

`host_uid` 为空时自动退回第 1 档（rekey 时退回第 2 档），
所以 1.0.0 的老载荷不需要改。v3 的 HTTP 客户端在握手后把 `sid3` 放进
`X-Yj-Session`，DNS 客户端把它当查询名前缀；服务端握手时按同一规则
派生会话 id（`listeners.py` 的 HTTP / DNS 握手分支），三处必须一致。

## 7.3 任务状态机

```
0 待发 ──► 1 已发 ──► 2 完成
              │
              └──► 3 失败
```

内部约定：植入体上报 `status=0` 表示执行完毕，
服务端 `core._on_result` 落库时做 `finish_task(tid, status if status else 2)`，
0 被转成 2。所以数据库和控制台里看到的是 2。

这样处理是为了让完成与未发送在库里能区分开。

## 7.4 服务端零依赖的代价

| 方案 | 优点 | 缺点 |
|---|---|---|
| FastAPI / Flask | 开发快 | 目标机 / VPS 要装一堆包，部署易失败 |
| PostgreSQL | 功能强 | 要运维数据库 |
| 纯标准库 + SQLite | 拷过去就能跑，零依赖 | 单机上限（对 C2 场景足够） |

代价是手写了 HTTP 服务、WebSocket、SOCKS5、msgpack 编解码、密码学原语。
换来的是 `tar` 一个目录扔到任何有 Python 3.8 的机器上，`systemctl start` 就完事。

## 7.5 项目结构

```
yitian/
├── common/
│   ├── purecrypto.py       x25519 / ChaCha20 / Poly1305 / AEAD / HKDF
│   ├── protocol_gen.py     【自动生成】协议常量（来自 spec/protocol.json，勿手改）
│   ├── codec.py            mini-msgpack（自研，支持 bytes）
│   ├── protocol.py         分帧 / SecureChannel / 握手 / 信封
│   └── config.py           Config / BuildSpec
├── server/
│   ├── core.py             TeamServer：消息分派 / 任务队列 / 发送封装
│   ├── registry.py         Session / Registry（内存态 + 事件订阅）
│   ├── store.py            SQLite（WAL）：builds / sessions / tasks / events
│   ├── listeners.py        Tcp / Http / Dns / Relay 四种监听器
│   ├── api/                REST + WebSocket + SOCKS5（1.0.3 拆包）
│   │   ├── operator.py     OperatorAPI：生命周期 / Handler / 鉴权分发 / WS 广播
│   │   ├── access.py       请求级访问日志 + 管理面审计（AccessLogMixin，1.0.4）
│   │   ├── router.py       _route：按路径分发给各领域路由组
│   │   ├── routes_*.py     core / tasks / builds / files / env / v2 六组路由
│   │   ├── shares.py       一次性下载票据 + 一行命令 + 延迟删除（ShareMixin）
│   │   ├── ratelimit.py    登录限速 + 真实客户端 IP（LoginRateLimitMixin）
│   │   ├── socks.py        SOCKS5 跳板（SocksServer / SocksStream）
│   │   └── common.py / websocket.py / httpd.py
│   ├── cs_builder.py       C# 轨植入体生成（调 csc.exe / mcs）
│   ├── cs_packer.py        C# 产物加壳（Deflate + ChaCha20 + 随机化 stub）
│   ├── cs/                 C# 源码（编译进 exe；Generated/YjProtoGen.cs 为协议常量生成物）
│   ├── linux_builder.py    Linux 轨：单 .py，curl|python3 一行命令
│   ├── android_builder.py  APK 生成
│   ├── plugins.py          7 个运行时能力包
│   ├── delivery.py         19 种投递形态生成
│   ├── bait.py             投递伪装（20 种文档图标 + 隐藏目录 + lnk）
│   ├── lnk.py              手写 MS-SHLLINK
│   ├── transfer.py         文件传输 / loot 管理
│   ├── logs.py             结构化 JSON 日志 + 独立审计日志 + 全局脱敏（1.0.4）
│   ├── errors.py           稳定错误码 ErrorCode + classify_error（1.0.4）
│   ├── cli.py              命令行入口
│   └── console.html        Web 控制台（单文件，无外部依赖）
├── implant/
│   ├── agent.py            植入体：4 种传输 + Executor + 主循环
│   └── ops.py              自运维：持久化 / 隐藏迁移 / 自毁 / 传播
spec/                       协议单一事实来源 protocol.json + 黄金向量 test_vectors.json
tests/                      33 个测试套件
tools/                      运维与调试脚本
tools/codegen/              gen_protocol.py：读 spec 生成三端协议常量（--check 给 CI）
tools/lock_deps.py          依赖锁文件生成（requirements*.lock，--check 校验）
tools/quality_gate.py       圈复杂度/大文件棘轮门禁（基线 tools/quality_baseline.json）
tools/local/                个人工作流/一次性脚本（.gitignore 忽略，只留本机；见 docs/tools-inventory.md）
```

## 7.6 tools/ 里的脚本

| 脚本 | 用途 |
|---|---|
| `deploy_srv.py` | 部署到远程服务器（幂等） |
| `verify_deploy.py` | 部署后端到端自检 |
| `build_cs.py` | C# 载荷构建；`remote=` 参数走跨机构建 |
| `install_refs.py` | 在服务器上装 C# 编译依赖（mono / csc） |
| `audit.py` / `xaudit.py` | 静态审计 |
| `chk.py` | 控制台内联 JS 语法检查 + 重复函数 / 缺失 id 检查 |
| `_env.py` | 环境变量读取（`need()` / `opt()`），漏填即 `SystemExit(2)` |
| `_tri_check.py` | 三方一致性校验（本地 / GitHub / 服务器） |
| `_tri_console.py` | `console.html` 三方一致性校验 |
| `_publish_audit.py` | 发布前跟踪文件敏感串扫描 |
| `secret_scan.py` | 敏感串 + 临时路径门禁（`--tracked` 给 CI，`--staged` 给 pre-commit；不回溯历史） |
| `codegen/gen_protocol.py` | 协议 SSOT 代码生成：spec/protocol.json → Python / C# / Java 常量 + 测试向量；`--check` 校验同步 |
| `lock_deps.py` | 依赖锁生成：requirements.in / requirements-dev.in → 带哈希的 requirements.lock / requirements-dev.lock；`--check` 校验 |
| `quality_gate.py` | 质量棘轮：函数圈复杂度 ≤20、文件 ≤500 行，超限存量进 baseline，禁止新增/增长 |

> `_env.py` / `_tri_check.py` / `_tri_console.py` 等带下划线的脚本是正式链路依赖，
> 不要按前缀当成临时脚本。个人开发流与一次性排障脚本已移到 `tools/local/`
>（已加入 `.gitignore`，只留本机），完整分类与理由见
> [docs/tools-inventory.md](../tools-inventory.md)。提交前门禁见 `.pre-commit-config.yaml`。

---

## 7.7 加密后端（1.0.2）

线格式始终是 RFC 7748 X25519 + RFC 8439 ChaCha20-Poly1305 + RFC 5869 HKDF。
`purecrypto.py` 的纯 Python 实现是零依赖兜底；装了 `cryptography`（OpenSSL）时，
模块导入会自动把 X25519 与 AEAD 切到标准库实现，密钥派生本来就用
`hashlib` / `hmac`。两者逐字节一致（`tests/test_crypto_backend.py` 随机对照），
所以装了库的服务端与没装库的载荷可以混跑，**没有协议版本变更**。

| 环境变量 `YJ_CRYPTO_BACKEND` | 行为 |
|---|---|
| `auto`（默认） | 有 `cryptography` 就启用标准后端，否则退回纯实现 |
| `pure` | 强制纯 Python（对照/排障） |
| `standard` | 强制标准后端，缺库启动即报错（生产推荐） |

启动日志的 `[*] 加密后端:` 一行会打印当前生效的后端。

> 1.0.2 只完成了 Python 侧（服务端 + Linux 轨在装了 cryptography 的目标机上）。
> C# 轨仍以 .NET Framework 4.0 为目标，平台 BCL 没有 AesGcm / ChaCha20Poly1305；
> Android 轨仍自带 RFC 8439 实现。三端切换标准原语需要先做协议套件协商
> （路线 B），设计记录见 [docs/adr/0001-crypto-migration.md](../adr/0001-crypto-migration.md)。

---

## 7.8 协议常量 SSOT（1.0.3）

协议里所有会同时出现在三端的常量，唯一事实来源是 `spec/protocol.json`：
魔数、协议版本（v2/v3）、HELLO/ACK 长度、帧上限、HKDF/PSK 信息串、会话 ID
前缀、host_uid 前缀与 `yj-huid`、AAD 方向字节、消息类型 `MSG_*`、任务状态
`TASK_*`、回放/乱序窗口。

```powershell
python tools\codegen\gen_protocol.py          # 修改 spec 后重新生成
python tools\codegen\gen_protocol.py --check  # CI/测试用：只校验不落盘
```

生成物（均带 `DO NOT EDIT - GENERATED ...` 头，不要手改）：

| 文件 | 消费者 |
|---|---|
| `yitian/common/protocol_gen.py` | `protocol.py` 的 `PROTO_VERSION / MAGIC / MAX_FRAME / MSG_* / TASK_* / HELLO_LEN_*` 等全部别名到它 |
| `yitian/server/cs/Generated/YjProtoGen.cs` | `YjProto.cs`（SecureChannel / Proto 常量）、`YjAgent.cs`（host_uid 前缀）；`cs_builder.py` 编译清单已包含 |
| `yitian/android/java/yj/ProtoGen.java` | `Proto.java` 常量、`Recon.java`（host_uid 前缀） |
| `spec/test_vectors.json` | `tests/test_protocol_ssot.py` 校验 sid/sid2/sid3、PSK、frame 与三端生成文件同步；CI 里另有 javac 编译检查 |

改协议常量的流程：只改 `spec/protocol.json` → 跑生成器 → 跑 `tests\test_protocol_ssot.py`
与 `tests\test_cs_build.py` → 提交（生成文件一起入库）。`gen_protocol.py --check` 已接入
GitHub Actions，手改生成文件或漏跑生成器会直接拦下。

---

## 7.9 结构化日志 / 审计 / 错误码（1.0.4）

启动期的 `print("[*] ...")` 行保持原样（部署验收依赖 `加密后端` 等关键词）；
运行期另走两条 JSON Lines 通道，默认写入数据目录的 `logs/`：

| 文件 | 内容 | 字段 |
|---|---|---|
| `logs/server.jsonl` | 访问日志、连接拒绝告警、内部错误 | `ts / level / logger / event_type / message / trace_id / session_id / duration_ms` + 扩展（`http.access` 带 method/path/status/source_ip；`conn.rejected` 带 component/cap） |
| `logs/audit.log` | 管理面操作审计 | `ts / actor / source_ip / action / target / result / trace_id / detail` |

- 审计动作：`auth.login`、`task.create`、`task.extend`、`build.create`、`file.pull/push/grab/upload/share`、`intel.collect`、`deliver.create`、`pivot.set`、`session.remove`、`loot.delete`、`payload.delete`、`bait.delete`、`share.download`。
- 全局脱敏：`mask_text` 处理 `token=` / `password=` / `secret=` / `authorization` / `cookie` 键值、`Bearer ...`、GitHub PAT、私钥块；启动时把 `api_token` / `api_password` / `_socks_pass` 登记为字面量密钥，Formatter 输出前统一替换为 `***`。
- 两个文件均按 5MB × 3 轮转，权限 600（POSIX；systemd `UMask=0077` 兜底）。`log_dir` 可改目录，`log_stdout` / `YJ_LOG_STDOUT=1` 可同时输出 JSON 到 stdout。
- 错误响应兼容：保留旧 `{"error": "..."}`，新增稳定 `error_code`（`yitian/server/errors.py` 的 `ErrorCode`）与 `trace_id`，响应头带 `X-Trace-Id`；`trace_id` 同时出现在对应 `http.access`、审计记录与 500 异常日志里。常见错误码：`ERR_AUTH_REQUIRED` / `ERR_AUTH_INVALID` / `ERR_AUTH_LOCKED` / `ERR_NOT_FOUND` / `ERR_PATH_FORBIDDEN` / `ERR_BODY_INVALID` / `ERR_BODY_TOO_LARGE` / `ERR_METHOD_NOT_ALLOWED` / `ERR_INTERNAL`。

> 未调用 `configure_logging` 时（测试直接构造 TeamServer）logger 挂 NullHandler 不落盘、审计为 no-op；`cli serve` 启动时自动初始化并打印 `[*] 结构化日志: ...` 行。

CI 门禁（1.0.5）：Ubuntu 3.10 / 3.12（`standard`，3.12 带覆盖率门禁 `--fail-under=40` 并上传 `coverage.xml`）、独立 `pure fallback` job（`YJ_CRYPTO_BACKEND=pure` 全量套件）、`quality gates` job（lock/secret/quality_gate/SSOT/compileall）、Windows `csc.exe` 构建 + C# 向量对拍；依赖统一从 `requirements-dev.lock` 以 `--require-hashes` 安装。

---

## 7.11 协议 v4 标准密码套件（1.0.6）

- 新生成载荷默认走 **v4**（suite 0x02）：P-256 ECDH（临时+静态两重）+ PSK → HKDF-SHA256
  （info=`yitian-v4-session`，72 字节）→ AES-256-GCM；HELLO/ACK 各 117 字节，前 4 字节
  `YJ\x04\x02`。旧 v2/v3 载荷继续可用（服务端双栈），psk/会话 ID/信封/分帧不变。
- 服务端首次启动生成 `server_p256.key`（32 字节标量，权限 600，位于数据目录），公钥注入
  C#（`ServerP256PubB64`）、Python（`server_p256_pub`）、Java（`SERVER_P256_PUB_HEX`）三端。
- Python 端 v4 需要 `cryptography`（懒加载；仅旧协议时仍可纯标准库运行）；C# 用 Windows
  CNG BCrypt P/Invoke（.NET Framework 4.0 可编）；Java 用 JCA（P-256 + AES/GCM/NoPadding）。
- 测试：`tests/test_protocol_v4.py` 覆盖原语 KAT、握手、通道重放/篡改、Python 载荷 v4 TCP E2E
  与 Java/C# 跨语言 ECDH/AES-GCM 对拍；`spec/protocol.json` 为常量唯一来源。

## 7.10 管理面安全边界（1.0.5）

- **CORS 默认收紧**：`cors_origins` 为空时不下发任何 `Access-Control-Allow-*`，只允许
  同源/同站调用；外部图形化分控跨域访问需在 `server.json` 配置白名单（例如
  `"cors_origins": "https://gui.example,http://127.0.0.1:8081"`）或显式 `"*"`
  （仅本地开发）。带 Origin 的响应统一 `Vary: Origin`。
- **请求体上限**：管理面 API 单次请求体默认 **32MB**（`max_body_mb`，1~256 可调），
  超限立即 `413` + `error_code: ERR_BODY_TOO_LARGE` + `trace_id`，服务端不读取请求体；
  大文件单次上传若确需更大再调该值，或在载荷侧分片。
- **质量棘轮**：`tools/quality_gate.py` 以 `tools/quality_baseline.json` 冻结存量
  超限函数（>20）与大文件（>500 行）；新代码若新增超限或让大文件继续变大，CI 失败。
  拆分大文件后可缩小基线，不允许直接刷新基线绕过。

---

