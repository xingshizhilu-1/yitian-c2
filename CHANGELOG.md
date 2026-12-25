# 变更记录

版本号规则：主版本.次版本.修订号。协议层做不兼容改动才升主版本；
向后兼容的扩展（例如 1.0.1 的 v3 HELLO 在尾部追加字段，服务端同时
接受 v2 / v3）只升修订号。载荷与服务端之间不要求版本号字符串相同，
以协议版本协商为准，同一版本的服务端可以继续服务 1.0.0 的老载荷。

## 1.0.3

任务书第二批：**P0-6 拆分 `api.py`** 与 **P1-4 协议常量 SSOT**。只做结构调整
与常量收敛，没有协议线格式变更、没有 API 语义变更；1.0.0 / 1.0.1 / 1.0.2
载荷继续可用。对外入口 `from yitian.server.api import OperatorAPI, SocksServer`
保持不变。

### Changed

- `yitian/server/api.py`（2863 行）拆为 `yitian/server/api/` 包：
  - `operator.py`：`OperatorAPI`（`__init__` / `_broadcast` / `start`+HTTP Handler /
    `stop` / `dispatch` / `_console` / `_ws_upgrade`）；
  - `router.py`：`RouterMixin._route`，按路径/方法把请求分发给六组领域路由；
  - `routes_core.py`（ping / sessions / packs / pivot）、`routes_tasks.py`
    （extend / task / tasks / events）、`routes_builds.py`（builds）、
    `routes_files.py`（loot / payloads / bait / deliver / share / ls / pull /
    push / grab / collect / upload 及 `_ls` `_upload` `_deliver`）、
    `routes_env.py`（stats / env）、`routes_v2.py`（`/api/v2/*` 及 `_v2_*`）；
  - `shares.py`（一次性下载票据 / 一行命令 / 延迟删除，`ShareMixin`）、
    `ratelimit.py`（登录限速 + 真实客户端 IP，`LoginRateLimitMixin`）、
    `socks.py`（SOCKS5 跳板）、`websocket.py`（帧编解码）、`httpd.py`（有界
    ThreadingHTTPServer）、`common.py`（`_ct_eq` / `BodyError` / 路径工具 /
    `_classify_payload` / `_local_ips` / v2 命令自省）。
  - 路由块逐段原样搬移，分发条件与原 `_route` 的 if 链一一对应；包 `__init__`
    重新导出 `OperatorAPI / SocksServer / _ExclusiveHTTPServer / _ct_eq /
    _confine` 等旧符号，`cli.py` 与测试的 import 不用改。
- `tools/xaudit.py` 改为拼接 `yitian/server/api/*.py` 做前后端路由对账；
  `tools/_tri_check.py` 与 `tools/_gh_verify.py` 的清单更新为 api 包内文件。

### Added

- 协议 SSOT：`spec/protocol.json` 是 MAGIC、协议版本（v2/v3）、HELLO/ACK 长度、
  帧上限、HKDF/PSK 信息串、会话 ID 前缀、host_uid 前缀、AAD 方向字节、消息
  类型、任务状态、回放/乱序窗口的唯一事实来源。
- `tools/codegen/gen_protocol.py`（纯标准库）：读 spec 生成
  `yitian/common/protocol_gen.py`、`yitian/server/cs/Generated/YjProtoGen.cs`、
  `yitian/android/java/yj/ProtoGen.java`、`spec/test_vectors.json`；
  `--check` 只校验不落盘（CI 门禁）。
- `protocol.py` 的公开常量全部改为生成值别名；`YjProto.cs`（SecureChannel / Proto）、
  `Proto.java`、`YjAgent.cs` 与 `Recon.java` 的 host_uid 前缀改用 ProtoGen；
  `cs_builder.py` 编译清单加入 `Generated/YjProtoGen.cs`。
- `tests/test_protocol_ssot.py`：生成同步、常量等于 spec、sid/sid2/sid3/PSK/frame
  黄金向量、三端生成文件头与消息常量、`javac` 真实编译 ProtoGen/Proto/Crypto。
- CI 增加 `gen_protocol.py --check` 与 `javac` 协议类编译步骤（Ubuntu / Windows
  任务都跑 SSOT 校验）。

### 文档

- README：版本 1.0.3；7.5 项目结构补 `api/` 包、`spec/`、`tools/codegen/`；
  新增 7.8 协议常量 SSOT 说明；测试套件 19 → 20；tools 表补 `gen_protocol.py`。
- 载荷参考体积随生成常量模块更新：C# 裸编译 352 → 353 KB（361472 字节）、Linux
  单文件 77 → 79 KB（81575 字节）、C# 加壳 153 KB（157184 字节）不变；README 体积表、
  产品介绍 PPT（第 11 页数字与各页版本号）与 `tests/test_sizes.py` 同步到 1.0.3 实测。
- `docs/p0-audit.md` 更新 P0-6、P1-4 完成状态。

### 未完成（后续版本）

- P0-1 三端统一标准原语（Python 侧可选标准后端已完成；C#/Java 需协议套件协商与
  C# 目标框架决策）；P0-4 工具目录整理；P1-1 / P1-2 / P1-3 / P1-5 / P1-6 及全部 P2。

## 1.0.2

任务书 P0 第一批落地 + 文档/数据口径对齐。协议线格式未变（v2/v3 继续可混跑），
1.0.0 / 1.0.1 载荷无需重新生成。逐项核对见 `docs/p0-audit.md`，密码学取舍见
`docs/adr/0001-crypto-migration.md`。

### 新增

- `purecrypto.py` 可选标准后端：装了 `cryptography`（OpenSSL）时自动把
  X25519 / X25519 base / ChaCha20-Poly1305 seal/open 切到标准库实现，线格式
  逐字节一致；`YJ_CRYPTO_BACKEND=auto|pure|standard` 可强制选择，非法值直接报错；
  纯实现保留为零依赖兜底与对照基线。启动日志打印当前后端。
- `tests/test_crypto_backend.py`：纯实现 vs 标准后端随机对照（8 组 X25519、
  7 组 AEAD 含空/15/16/17 字节边界与 4KB 载荷）+ 篡改拒绝 + 非法后端变量报错；
  未装 cryptography 时明确 SKIP。
- 启动期配置校验 `common.config.validate_config()` + `ConfigError`：端口范围、
  端口冲突、token 长度、数值区间、TLS 成对与文件存在、数据目录可写、URI 形态。
  `cli serve` 校验失败打印原因、退出码 2、不写盘不 bind。`tests/test_config_validation.py`。
- API / 控制台统一安全响应头：`X-Content-Type-Options: nosniff`、
  `X-Frame-Options: SAMEORIGIN`、`Referrer-Policy: no-referrer`；`/console`
  额外下发 CSP（禁外链脚本/样式、禁 iframe 嵌套、WS 仅同源）。
- HTTP 传输监听与 API 服务的并发连接上限（`BoundedSemaphore(256)`，满则直接关
  连接），TCP 监听并发上限（`asyncio.Semaphore(1024)`）。
- GitHub Actions CI：Ubuntu Python 3.10 / 3.12 测试矩阵（跳过无 csc 的
  `test_cs_build`）+ Windows 真实 `csc.exe` 构建 C# 载荷。
- `tests/_runall.py` 支持 `YJ_SKIP_TESTS`，汇总区分 PASS / FAIL / SKIP。

### 修复

- `/api/v2` 的 `host_label` 重复主机名：C# 上报的 username 已是 `域\用户`，
  工作机组下变成 `DESKTOP-XXX\DESKTOP-XXX\user`（1.0.1 线上实测）。现在含
  反斜杠的用户名原样显示，不再重复拼 hostname。
- 启动日志把完整 API token 与 SOCKS 密码写进 `/var/log/yitian.log`（0644）。
  1.0.2 起日志只打印脱敏值，systemd unit 增加 `UMask=0077`，部署脚本把日志
  chmod 600；完整值读 `server.json`。
- `loot_path` 改用 `realpath` 解析，堵住 loot 目录内符号链接指向外部时的逃逸
  （原 `normpath` 只挡 `..`，字面路径检查会被链接绕过）。

### 文档 / 数据

- README：版本升到 1.0.2；说明载荷体积表是 Windows csc 参考构建（157184 /
  360448 / 79407 字节），线上 Mono/mcs 构建的 `sizes.json` 实测不同（约
  156.5 / 366.5 / 73.7 KB）以控制台为准；修正 1080 端口实际绑定（本地默认
  回环，部署脚本显式 `0.0.0.0` + RFC 1929 认证）；修正「`--lang cs` 只能在
  Windows 编译」与 5.4 Mono 路线的矛盾；补 7.7 加密后端、19 个测试套件、
  附录 C `cryptography` 行。
- `tests/test_sizes.py` 参考体积改为 1.0.2 实测值（Linux 79407 字节），并注明
  与线上 Mono/mcs 实测值的口径区别。

### 未完成（后续版本）

- P0-1 三端都换标准原语：需先做协议套件协商（路线 B）并确定 C# 目标框架
  （.NET 8 单文件 或 .NET Framework 4.0 + BCrypt P/Invoke），见 ADR 0001。
- P0-4 工具目录整理（`_env.py` 等为运行必需，不能按前缀一刀切）、
  P0-6 `api.py` 拆分、全部 P1 / P2 条目。

## 1.0.1

主线是解决同一个载荷投到多台机器上服务端认不出它们；另外修了几处
实测出来的构建与持久化问题，并把载荷体积改为构建时实测记录。

### 修复

- 同一份载荷在多台机器上跑，只有最后一台能操作，其余命令全部超时。
  根因是会话键只有 `build_id`，同一出口 IP 后面几台机器再撞一层，
  服务端把两条连接并成一条，两台来回抢 `channel`。
- HTTP / DNS 轨的同 NAT 多机隔离补齐：v3 载荷的会话名由 `host_uid`
  派生（`sid3`），服务端建会话、数据帧寻址、rekey 与重启恢复都按同一
  规则；此前只有 TCP 握手认 `host_uid`，HTTP/DNS 第二台在数据帧阶段
  仍按老名字 `base_sid` 查到第一台，表现仍是「一台在线、另一台超时」。
- 同一台机器换过载荷（改了 `--name` 重新打包）之后，新载荷握手会挂到
  旧 build 的会话上。症状同样是「上线成功、命令全超时」，
  而面板上那台机器看着还是绿的。`by_host` 现在必须同时校验 `build_id`。
- 命令行 `gen` / `bait` / `deliver` 的 `--port` 默认值写死 8443，
  服务端实际监听 18443 时生成的载荷永远连不上；不填端口现在取配置里的
  `tcp_port`。控制台与 API 一直传显式端口，所以此前只在命令行路径暴露。
- 自动隐藏迁移（`HideSelf`）前不清理旧副本，隐藏目录里的副本会随每次
  执行堆积；现在和启动目录一样先扫掉本族旧副本，跨驻留目录也清。
- Android APK 清单的 `versionName` / `versionCode` 改为跟随版本源
  （1.0.1 / 10001）；Linux 单文件载荷上报的 `ver` 改为 `1.0.1-py`，
  不再写死 1.0.0。

### 新增

- `host_uid`：运行时从机器自身派生的主机身份，
  Windows 取 `MachineGuid` + 用户 SID，Linux 取 `/etc/machine-id`，
  Android 取 `ANDROID_ID`，`SHA256("yj-huid|…")[:16]`。
  同一台机器稳定、不同机器不撞，只读不落地。
- 协议 v3：`HELLO` 从 67 字节扩到 83 字节，尾部追加 `host_uid`。
  服务端按第 3 字节的版本号分流，v2 老载荷行为完全不变，可混跑。
  三端植入体（C# / Python / Java）能取到 `host_uid` 时走 v3，
  取不到（极老系统缺少 machine-id / ANDROID_ID 为空）自动退回 v2。
- `host_uid` 放在握手层而不是 `REGISTER` 里。TCP 会话复用决策发生在
  握手之后、`REGISTER` 之前，等 `REGISTER` 到的时候第一台的 `channel`
  已经被顶掉了，救不回来。
- 会话 ID 派生加一档：有 `host_uid` 时用 `SHA256("yj-sid3"|build_id|host_uid)`，
  否则退回按 IP 派生。HTTP / DNS 的 v3 植入体从握手起就用 `sid3` 作为
  `X-Yj-Session` / DNS 查询前缀，服务端建会话时按同一规则派生 id。
- `wipe` 令牌改为 `WIPE-` + 本机 `host_uid` 前 8 位。此前按 `build_id` 算，
  同 build 的多台机器令牌完全相同，一条 `wipe` 会清错机器。
- 控制台标题栏显示 `hu:` 前 8 位；多选 `wipe` 时逐台核对令牌，
  不匹配会列出主机名二次确认。
- 构建成功时把真实载荷体积写入 `sizes.json`；`/api/env` 新增 `sizes`
  字段，控制台按实测值动态渲染，没构建过的形态显示「未构建」；
  新增 `tests/test_sizes.py` 把文档里的体积和实测绑在一起。
- `tests/test_multi_session.py` 补 HTTP / DNS 真实监听器握手的同 NAT
  双机回归用例（此前只手工构造 `Session`，测不到监听器的寻址回退）。

### 升级说明

- 老载荷（v2）继续能用，只是没有 `host_uid`，同 NAT 多机仍会互顶。
  要享受修复效果需要重新生成载荷；HTTP / DNS 的 v3 载荷会用 `sid3`
  作为会话名，服务端按同一规则建会话，不需要额外配置。
- 服务端首次启动会自动给 `sessions` 表补 `host_uid` 列，不需要手工迁移。
- 会话 ID 会变：老会话是按 `build_id`（HTTP 再叠 IP）派生的，
  新载荷带 `host_uid` 后走第三档派生。这是预期行为，
  重新上线一次就稳定了。

## 1.0.0

首个正式版本。此前所有内部迭代不再单独记录。

### 传输

- TCP / HTTP(S) / DNS / P2P 四条通道，同一份植入代码可切换
- TCP 长连接带动态读超时：按 sleep 周期放大，休眠唤醒后能自己重连
- HTTP/DNS 走拉模式，服务端用 outbox 排队，植入体下次轮询时一并取走
- 半开连接主动回收：静默超阈值就关 socket，不等内核 keepalive 两小时

### 植入

- Windows C# 轨：94 条内置命令，无需下发能力包
- Linux Python 轨：单文件 .py，不依赖第三方库
- Android Java 轨：反射调用系统 API，无需 NDK
- Windows 侧只保留 C# 轨。Python 在 Windows 上要带解释器、落地体积大、
  还容易被 EDR 按脚本宿主拦，收益不抵成本，已下线

### 会话与任务

- 会话按 build_id 复用，重连不新建记录，控制台不闪
- 任务幂等：重连时服务端会把「发了没回」的任务重投，植入端见过 task_id
  就只补发结果、不重复执行。三端都有这道挡板，上限 512 条 FIFO
- 服务端重启后从 DB 恢复历史会话，标记为离线，可继续查历史任务

### 文件

- upload / download 双向传输，走独立通道，不占任务队列
- HTTP 下载支持 Range 断点续传（206 / 416 / Content-Range）
- 单次上传上限 8MB，更大的文件用 download 反向拉

### 持久化

- persist：写启动项 + 计划任务，副本自动改名为系统缓存类进程名
- evtpersist：WMI 事件订阅，重启后由系统自己拉起
- unpersist：清理全部落地痕迹
- 持久化闭环已实测：植入 → 装启动项 → 杀掉主进程 → 副本自动上线 → 命令可执行
- 启动目录副本去重：装启动项前先扫掉本族旧副本。此前每执行一次 persist
  就多复制一份，跑一晚能堆到 30 个同名 exe 躺在启动目录里，既扎眼又占空间

### 控制台

- 单文件 console.html，无前端构建步骤，直接浏览器打开
- WebSocket 实时推送会话与任务事件
- 回连地址可手填 IP/域名，带默认候选

### API

- `/api/v2/*` REST 接口，支持 CORS，可对接自研图形化分控
- 接口清单与字段说明见 `docs/api-v2.md`

### 已知限制

- 单次上传 8MB 硬上限，无分块
- HTTP 通道请求体 1 MiB
- Android 轨需要 SDK 放在纯 ASCII 路径下（aapt2 不支持非 ASCII）
- C# 轨编译需要 .NET Framework 4.0 编译器与 nuget 引用程序集
- C# 源码按 C# 5 写：编译机上的 csc 只到 4.0.30319 这一代，
  没有 async/await，也不用字符串插值和 nameof
