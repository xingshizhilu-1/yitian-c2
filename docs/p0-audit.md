# P0 任务书逐项核对（1.0.2）

> 任务书基于静态梳理，部分结论与代码现状不符。这里逐项记录 1.0.2 的
> 实际改动、已存在的能力与顺延项，避免「按书改完」与「线上真实状态」脱节。

## 1.0.3 新增完成

| 编号 | 任务书要求 | 实际状态 |
|---|---|---|
| P0-6 | 拆分 `api.py`（2818 行） | **已完成**：拆为 `yitian/server/api/` 包 15 个模块（operator / router / routes_core / routes_tasks / routes_builds / routes_files / routes_env / routes_v2 / shares / ratelimit / socks / websocket / httpd / common / __init__）。路由按领域分组，`OperatorAPI` 用 Mixin 组合；对外 `from yitian.server.api import OperatorAPI` 不变；xaudit 与三方校验清单已适配；测试 20 套件通过 |
| P1-4 | 协议与常量 SSOT | **已完成**：`spec/protocol.json` → `tools/codegen/gen_protocol.py` 生成 Python / C# / Java 三端常量与 `spec/test_vectors.json`；`protocol.py`、`YjProto.cs`、`Proto.java`、`YjAgent.cs`、`Recon.java` 改为消费生成常量；`--check` 接入 CI，新增 `test_protocol_ssot.py` |

> 说明：任务书建议的 `api/middleware/*`、`api/sse/*`、`api/static/*` 未按原字样
> 拆分——本项目实际是「单文件控制台 + Mixin 组合的 OperatorAPI」，按真实耦合关系
> 拆成上表模块；console.html 保留在 `yitian/server/console.html` 以不破坏既有
> 工具与测试的路径，SSE 实际是 WebSocket（方法在 operator.py / websocket.py）。

## 已完成 / 已落地（1.0.2）

| 编号 | 任务书要求 | 实际状态 |
|---|---|---|
| P0-1 | 淘汰自研密码学，路线 A（Python 侧标准原语） | **部分完成**：`purecrypto.py` 增加 `cryptography`（OpenSSL）标准后端，逐字节兼容、无协议变更；`YJ_CRYPTO_BACKEND` 切换；新增 `test_crypto_backend.py`。三端统一切换需协议套件协商，见 ADR 0001 |
| P0-2 | 文件路径沙箱 | `transfer._safe_name`、`loot_path` 原有 .. 拦截；本版 `loot_path` 改用 `realpath`，补上符号链接逃逸。`tests/test_hardening_102.py` 覆盖 |
| P0-2 | 管理面鉴权限流 | 原有：登录 15 分钟窗口 10 次锁定（按真实客户端 IP，可信反代网段才认转发头）、Bearer 恒定时间比较、CORS `*` + token 头、请求体上限 140MB。本版补：所有 API/控制台响应统一安全头（nosniff / X-Frame-Options / Referrer-Policy）与控制台 CSP |
| P0-2 | 构建器命令注入 | 已核对：`cs_builder` / `cs_packer` / `android_builder` 均为 `subprocess.run(list)`，无 `shell=True`；`BuildSpec.name` 经 `_safe_payload_name` 清洗 |
| P0-3 | 超时 / 体积上限 / 畸形包 | 原有：TCP 握手 15s、HTTP 请求体 1MiB、HTTP 单连接 20s、API 单连接 300s、DNS 缓冲/槽位上限、TCP 帧上限 32MiB 前置检查；`tests/test_hardening.py` 覆盖。未做：HTTP Header 行数/长度细粒度上限（标准库 `http.server` 自带 100 行/65536 字节限制） |
| P0-3 | 有界线程池 | 本版补：HTTP 传输监听与 API 服务 `BoundedSemaphore(256)`（满则直接关连接）；TCP 监听 `asyncio.Semaphore(1024)`。机制是「有界拒绝」而非排队线程池 |
| P0-5 | 启动期配置校验 | 本版新增 `config.validate_config()` + `ConfigError`：端口范围/冲突、token 长度、数值区间、TLS 成对与文件存在、数据目录可写、URI 形态；`cli serve` 校验失败退出码 2 且不写 server.json。`tests/test_config_validation.py` |
| P0-5 | 异常不泄栈 | 原有：CLI 统一兜底只打 `类型: 消息`（`YJ_DEBUG=1` 才打栈）；API 返回 JSON `{"error": ...}`。未做：全量错误码枚举体系（顺延） |
| 额外 | 安全与数据口径 | 启动日志 token/SOCKS 密码脱敏；systemd `UMask=0077` + 部署 chmod 600 日志；`host_label` 去重；README/CHANGELOG/测试口径更新；CI workflow |

## 顺延到后续批次（任务书 P0 内）

| 编号 | 原因 |
|---|---|
| P0-4 | 下划线脚本里 `_env.py` 被 `deploy_srv.py` / `verify_deploy.py` / `build_cs.py` 引用，`_tri_check.py` 是三方一致性校验入口，不能按「下划线=临时」一刀切。建议单独做一次工具分类（保留运行必需 / 移入 `tools/local/` 并 ignore / 删除），本次未动。历史凭据清理按业主指示不处理 |
| P0-1 三端 | 见 ADR 0001：C# .NET Framework 4.0 无平台 AEAD，Android 需套件协商；须先定目标框架/协议 v4 套件字段 |

## 顺延（P1 / P2）

P1-1 `YjAgent.cs` 拆分、P1-2 Linux 轨拆分、P1-3 数字后缀清理、
P1-5 结构化 JSON 日志与审计日志、P1-6 更细的覆盖率/分支保护、P2 依赖锁定/文档体系/语义化发布/次级模块拆分/
压测基线/复杂度卡点：均未在 1.0.2 实施，按任务书顺序留待后续版本。

## 验证方式

- 本地：`python tests/_runall.py`（1.0.3 为 20 套件；纯实现与 cryptography 后端各跑一遍）。
- 协议 SSOT：`python tools/codegen/gen_protocol.py --check`。
- 部署后：`python tools/_tri_check.py`、`python tools/deploy_srv.py --status`、
  `/api/v2/state`、`/console` 响应头与启动日志 `加密后端` 行。
