# P0/P1 任务书逐项核对（1.0.2 – 1.0.4）

> 任务书基于静态梳理，部分结论与代码现状不符。这里逐项记录 1.0.2 的
> 实际改动、已存在的能力与顺延项，避免「按书改完」与「线上真实状态」脱节。

## 1.0.4 新增完成（按《p0剩余项-gemini分析》批次）

| 编号 | 任务书要求 | 实际状态 |
|---|---|---|
| P0-4 | tools/ 分类治理（不做历史凭据清理） | **已完成**：按引用关系三分类，清单见 `docs/tools-inventory.md`；A 类 13 个正式工具保留（`_env.py` / `_tri_check.py` / `_tri_console.py` / `_publish_audit.py` / `build_cs.py` / `deploy_srv.py` / `verify_deploy.py` / `install_refs.py` / `audit.py` / `xaudit.py` / `chk.py` / `secret_scan.py` / `codegen/gen_protocol.py`）；B 类 17 个个人/一次性脚本移入 `tools/local/` 并被 `.gitignore` 忽略（已 `git rm --cached`，本机仍可用）；C 类无删除。新增 `secret_scan.py --tracked/--staged`、`.pre-commit-config.yaml`，CI 三 job 均跑 `--tracked`。**未触碰 git 历史** |
| P1-6 | CI 自动化测试与覆盖率门禁 + 残余验证 | **已完成**：新增 5 套件（20→25）——`test_api_boundaries`（行数告警 500/硬上限 650 + 无循环导入 + Mixin 组合）、`test_route_matrix`（44 条路由未授权 401 + error_code/trace_id + 安全头矩阵）、`test_semaphore_bounds`（cap=2 打满即拒、不增线程、finally 归还、归还后可服务）、`test_protocol_vectors`（Java javac/java 与 C# csc.exe 真实编译运行消费 spec/test_vectors.json）、`test_logging_audit`；`.coveragerc` + `coverage run` 子进程采集；本地标准后端基线 **35.5%**（9310/6008），CI 门禁 `--fail-under=30` 并上传 `coverage.xml`；CI 增加 pure-fallback job、Ubuntu 3.10/3.12 矩阵、Windows C# 向量对拍；分支保护在推送后启用（见交付说明） |
| P1-5 | 结构化 JSON 日志 / 审计 / 脱敏 / 错误码与 trace_id | **已完成**：`yitian/server/logs.py`（`server.jsonl` + `audit.log`，5MB×3 轮转、600 权限、JSON Lines、全局 `mask_text` + `register_secret`）；`errors.py`（`ErrorCode` / `classify_error`）；API 错误保留 `error` 并新增 `error_code` / `trace_id` 与 `X-Trace-Id` 响应头；`api/access.py`（AccessLogMixin）为每个请求分配 trace 并写 `http.access`，管理面写审计（auth.login / task.create / build.create / file.* / intel.collect / deliver.create / pivot.set / *.delete / share.download）；`httpd.py`/`listeners.py` 并发拒绝写 `conn.rejected`；`cli serve` 初始化日志（启动 `print` 行与 `加密后端` 关键词保持不变）；`log_dir`/`log_stdout`/`YJ_LOG_STDOUT` 开关；`tests/test_logging_audit.py` 覆盖 |
| P0-1 决策 | ADR 0001 定稿（仅文档） | **评审稿已写入，状态 Proposed，待业主签字**：D1 推荐保持 .NET Framework 4.0 + Windows CNG BCrypt P/Invoke（备选 .NET 8 单文件）；D2 标准套件 `0x02` 推荐 ECDH P-256 + HKDF-SHA256 + AES-256-GCM；D3 protocol v4 字段清单与 legacy 过渡窗口（1.0.x 保留 v2/v3、1.1.x 可关、2.0.0 删除手写原语）。本批不改任何密码代码/线上字节 |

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

P1-1 `YjAgent.cs` 拆分、P1-2 Linux 轨拆分、P1-3 数字后缀清理、P0-1 三端编码
（需 ADR 签字）；P2 依赖锁定/文档体系/语义化发布/次级模块拆分/压测基线/复杂度卡点。

## 验证方式

- 本地：`python tests/_runall.py`（1.0.4 为 25 套件；`YJ_CRYPTO_BACKEND=standard` 与 `pure` 各跑一遍）。
- 协议 SSOT：`python tools/codegen/gen_protocol.py --check`。
- 门禁：`python tools/secret_scan.py --tracked`；覆盖率：见 `.coveragerc` 与 CI `coverage.xml`。
- 部署后：`python tools/_tri_check.py`、`python tools/deploy_srv.py --status`、
  `/api/v2/state`、`/console` 响应头与启动日志 `加密后端` 行。
