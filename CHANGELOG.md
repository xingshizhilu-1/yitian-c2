# 变更记录

版本号规则：主版本.次版本.修订号。协议层做不兼容改动才升主版本；
向后兼容的扩展（例如 1.0.1 的 v3 HELLO 在尾部追加字段，服务端同时
接受 v2 / v3）只升修订号。载荷与服务端之间不要求版本号字符串相同，
以协议版本协商为准，同一版本的服务端可以继续服务 1.0.0 的老载荷。
每一段按十进制 0–9 计数，满 10 进位（例如 1.3.9 之后是 1.4.0）。
此前误记为 1.3.10–1.3.12 的三个版本已更正为 1.4.0–1.4.2。

## 1.5.3

- **C# 轨补齐登录验证**：新增内置 `mailtest`（IMAP/POP3/SMTP 原始协议登录校验，支持隐式 TLS 与 SMTP STARTTLS/AUTH LOGIN/PLAIN）与 `sshcheck`（OpenSSH `ssh.exe` BatchMode 私钥验证或 `plink` 口令验证），与 Python `cred` 包的凭据登录验证命令对齐；C# 内置命令 101 → 103 条，命令面板与帮助同步。

## 1.5.2

- **删除「免杀优先」预设**：移除构建面板的 `stealth` 预设按钮（`console.html`）与 `PRESETS.stealth` 定义（`console-build.js`），保留「快速上线 / Linux / 安卓」三个预设；需要轮询时可在「模式」下拉手动选择 beacon 并调整 sleep/jitter。手册 1.4 预设说明同步更新。

## 1.5.1

- **本地凭据自动采集增强（Python + C#）**：新增 `vpn`（OpenVPN `.ovpn` 配置解析、`auth-user-pass` 外置/内联账号密码、证书私钥落盘）、`sshkeys`（OpenSSH/PuTTY 私钥内容、`~/.ssh/config` 主机解析、known_hosts）、`email`（Thunderbird 账号配置与 `logins.json`/`key4.db` 落盘、Outlook 配置线索、cmdkey 邮箱项）、`secrets`（`.git-credentials`/`.aws`/`.docker`/`.kube`/FileZilla/WinSCP/PuTTY 会话等常见本地凭据文件）、`credall` 聚合；C# `collect scope=creds` 附带 `advanced` 结果。
- **邮箱密码解密**：Python 与 C# 的 `loot` 新增 `thunderbird` 分支，复用现有 NSS `key4.db + logins.json` 解密逻辑，将 Thunderbird 保存的账号密码解成明文；Firefox/Thunderbird 合并为通用 `_nss_pass`/`NssPass`。
- **凭据登录验证**：Python `cred` 包新增 `mailtest`（IMAP/POP3/SMTP 账号密码验证）与 `sshcheck`（OpenSSH 私钥 BatchMode 或 plink 口令登录验证）。
- **横向传播增强**：修复 `spread mode=lan` 的 CIDR 解析（支持 `x.x.x.0/24`）并新增端口参数；SMB 横向新增 `method=auto|schtasks|sc|wmi` 回退与当前会话（空凭据）复用；Python `spread mode=auto` / C# `lateral` 支持 445 探测 + 凭据列表逐条 net use（限制单机尝试数）+ 成功后投放启动。
- **冗余清理与缺陷修复**：删除 3 个无引用方法（`BuildSpec.to_dict`、`EndpointPool.cfg_for`、`Agent._jittered_sleep`）；清理 server/implant 模块约 270 处未使用 import（保留 `listeners/common` 等对外重新导出的门面）；修复能力包 `exec()` 命名空间缺 `__package__` 导致 `from . import ops` 失败的问题；`spread` 能力包改为委托执行器内置实现（去重）；执行器 `_cmd_spread` 移入 `ops_spread` 以降低复杂度/行数。
- **测试与文档**：新增 `tests/test_cred_collect.py`（套件 47 → 48）；更新手册命令表/能力包表/横向流程与 v2 `can` 计数（C# 101 / Python 57 / Android 24）；架构模块数 105 → 107。

## 1.5.0

- **移除投递功能（做减法）**：删除控制台右栏「投递」标签页、投递表单与全部前端 `dv-*` 逻辑（`console.html` / `console-files.js` / `console-boot.js` / `console-core.js` / `console-build.js` / `console.css`）；右栏只保留「构建」，右侧标签栏同步移除。
- **后端与 CLI 一并删除**：移除 `yitian/server/delivery/`（19 种投递外壳生成）、`bait.py`、`lnk.py`；移除 `/api/deliver`、`/api/deliver/kinds`、`/api/upload`、`/api/bait`、`/api/bait/<name>` 路由及其访问审计/路由分发项；移除 CLI `bait` 与 `deliver` 子命令（`cmd_bait` / `delivery_kinds` / `cmd_deliver`）。
- **测试与文档同步**：删除 `tests/test_delivery_unit.py`（套件 48 → 47），更新 `test_cli_commands_unit` / `test_route_matrix` / `test_confine`、`tools/_tri_check.py`、`tools/chk.py` 与质量基线；手册移除 2.7 投递、3.4 投递文件章节与相关树/审计/测试条目，架构文档移除 delivery 层与调用链；`docs/api-v2.md` 边界说明同步去除 `/api/deliver*`。

## 1.4.9

- **固定一行命令复用构建身份**：`/api/bootstrap` 的 `prepare_spec` 校验并规范化 `reuse_build`（build_id hex 或名称；不存在返回 400），`build_once` 每次现构建时解析并填入旧 `build_id`/`build_token`；固定一行命令 `/b/<token>` 生成的载荷与所选旧 build 同身份，同会话热更新验签可通过。
- **一键更新严格同身份匹配**：C# / Linux / Android 构建器在 build 记录 `meta` 写入产物 `sha256`；`_auto_payload` 只接受与会话构建记录 sha256 一致的产物（优先 `meta.path`，丢失时按哈希在 `payloads/` 查找），不再按同名/最新包猜测；找不到返回 409，并提示用「复用于热更新」或 CLI `gen --reuse-build` 重建同身份包。

## 1.4.8

- **热更新同身份闭环**：C# / Linux / Android 构建器在 build 记录 `meta.path` 写入产物路径；一键更新优先选同 `build_id` 的构建产物，再退回同名最新包与当前平台最新包；控制台构建面板新增「复用于热更新（同 build 身份）」旧 build 下拉，默认不再下载即删除服务器副本；CLI `gen` 新增 `--reuse-build`，并补齐 `--lang apk` 与 Android 构建分派。
- **运维页会话隔离与能力守卫**：切换会话时关闭旧 PTY、清空配置/画像/更新状态并按需重载，顶部显示当前目标；必须先「读取当前配置」才能「应用热配置」；PTY、实时桌面、分块传输、热配置、热更新按钮按会话 `caps` 与 TCP/relay 传输禁用并显示中文原因；命令面板与快捷条按 `/api/v2/sessions` 的 `can` 清单过滤。
- **文件页情报收集统一**：C# 也走 `/api/collect` 并落盘 `recon_*.json`；旧载荷不支持结构化 collect 时才回退 `sysinfo` 并提示未落盘。
- **构建表单高级策略校验**：endpoints / rhythm / mesh 三段 JSON 失焦即校验并标红，生成前拦截并指出具体哪段错误；配置摘要新增「策略」行显示多端点数量、节律/Mesh 是否启用与复用的 build。
- **文档同步**：手册补齐实时桌面、PTY、分块传输、运维四页与 CLI `update/profile/config/xfer/term/desk`、`gen --reuse-build` 示例，修正过时的 `lite`/套件计数；`docs/api-v2.md` 明确 v2 覆盖边界与计数。

## 1.4.7

- **环境画像与对抗建议重构**：`advise()` 新增结构化字段 `risk_label`、`score`（0–100）、`platform`、`confidence`、`summary`、`findings`（环境信号）与 `recommendations`（按平台区分的建议动作），保留原有 `risk`/`ops_plan`/`persistence`/`notes` 兼容；非 Windows 平台不再下发 Windows 专用 `ops_plan`（Android 建议 `persist`、Linux 建议 `cron`）；新增 `profile_for()`，载荷未上报环境时以会话元数据兜底并标注低置信度。控制台画像卡片改为风险徽标、评分、元信息行、标签、环境信号/建议动作双栏与原始 JSON 折叠展示。
- **热更新一键化**：运维面板移除 `payload_name`、`url_base`、`inband` 等设置，只保留「一键更新」按钮；服务端按会话平台（`.apk`/`.py`/`.exe`）自动选择最新匹配构建包（同 build 名称优先），成功后回显所选包名并轮询阶段；`POST /api/update` 的 `payload_name` 可省略，CLI `update` 位置参数改为可选。
- **清理设计编号**：移除界面、注释、CLI 帮助、文档与更新日志中的功能编号标签，保留技术性十六进制/字体/格式化引用。

## 1.4.6

- **Android BOOT_COMPLETED 被厂商拦截时的 JobScheduler 接力**：新增 `scheduleKick`（job id 9002，persisted 单次任务，最小延迟 60 秒、最迟 120 秒、要求网络），`armWakeups` 与 `GateJob.onStartJob` 负责续排下一棒；即使华为/EMUI 阻止 BOOT_COMPLETED 广播，重启后仍可由 JobScheduler 恢复执行并拉起前台服务。保留 9001 周期任务作为兜底。

## 1.4.5

- **修正 Android 持久化重复重排**：`GateJob.onStartJob` 与 `Svc.onStartCommand` 不再调用 `armWakeups`，避免 JobScheduler 自触发重排与 Alarm 被反复删建；只在 `Main` 首次打开、`Boot` 广播、`Wake` 闹钟触发和 `persist` 命令时布置下一次唤醒。

## 1.4.4

- **Android TCP 心跳与半开连接自愈**：`TcpTransport` 设置 15 秒 `SO_TIMEOUT` 作为读超时标记；`Agent.sessionLoop` 每 15 秒发送 `MSG_PING`，40 秒无回包主动断开重连。修复服务端重启/部署后 socket 半开导致线索会话永久停在“在线但无响应”的问题（也是此前部署后必须 `am force-stop` 才能重新上线的原因之一）。

## 1.4.3

- **Android 开机/定时拉起链路加固**：
  - 新增 `Agent.Wake` 广播接收器 + 单次 `AlarmManager` 唤醒（允许精确闹钟时用 `setExactAndAllowWhileIdle`，否则 `setAndAllowWhileIdle`），每次触发自动重排 15 分钟后的下一次唤醒并拉起前台服务。
  - 新增 `Agent.GateJob` (`JobService`)，以 `periodic 15min + setPersisted(true) + NETWORK_TYPE_ANY` 注册，系统重启后自动恢复；作为 BOOT_COMPLETED 被厂商拦截时的第二梯队。
  - `Agent.Boot` 处理 `BOOT_COMPLETED / QUICKBOOT_POWERON / MY_PACKAGE_REPLACED / USER_PRESENT` 时同时重排 Alarm 与 JobScheduler 并拉起服务；`Main`/`Svc` 启动时也会自动布置持久化，不必依赖操作员先发 `persist`。
  - `persist` 返回 Alarm/JobScheduler/电池优化白名单状态；Manifest 增加 `FOREGROUND_SERVICE_DATA_SYNC`、`SCHEDULE_EXACT_ALARM`、`REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`。拉起服务前短暂持有 `PARTIAL_WAKE_LOCK` 15 秒。

## 1.4.2

- **修复 热更新默认下载地址**：`UpdateManager._default_base()` 优先使用配置 `public_url` / `update_url_base`；`deploy_srv.py` 部署时把 `https://<YJ_DOMAIN>` 写入 `public_url`。此前生产 `https_port=0` 时默认拼出 `http://payload.x5m.pro:18080`（HTTP 传输监听器，不提供 `/u/` 票据），导致不带 `url_base` 的更新直接下载失败；现在默认走 Caddy 公网 HTTPS 入口。

## 1.4.1

- **Android `ls` 输出对齐三轨协议**：Android `Cmd.ls` 改为 `d <size>  YYYY-MM-DD HH:mm  name` / `- <size>  YYYY-MM-DD HH:mm  name` 标准格式（与 C#/Python 一致）；服务端 `/api/ls` 同时兼容旧 Android `<DIR>` / 日期开头的四列格式，文件页列目录不再出现整行脏条目或把文件误判为目录。

## 1.4.0

- **修复 `/api/ls` 与 `/api/upload` 方法缺失**：`RouterMixin` 未混入 `FileUploadMixin`，导致文件页列目录与上传接口抛 `AttributeError: 'OperatorAPI' object has no attribute '_ls'`。已补入路由组合；配合 Android 默认工作目录改为应用专属外部目录、download JSON 头与错误状态码、`grab_android`，Android 文件页列表/上传/下载/打包全链路验证通过。

## 1.3.9

- **Android 平台感知命令面板 + 真机联网直连验证**：
  - 服务端 `_v2_android_cmds()` 从 `Agent.java` dispatch 自动提取 Android 命令集，`_v2_caps_for` 按 `meta.lang=java` / `os=Android` 返回 Android 能力列表（不再回落成 Windows+Python 并集）；`/api/v2/commands` 增加 `android` 轨，命令分组新增「移动端」。
  - 控制台命令表拆分为 `WIN_CMD_SPEC` 与 `ANDROID_CMD_SPEC`：选中 Android 会话后自动切换命令白名单、帮助、Tab 补全、placeholder、常用操作条（短信/联系人/通话记录/应用列表/设备画像/持久化等），不再展示 PowerShell/注册表/注入/内核/凭据转储等 Windows 模板。
  - Android 载荷补齐 `sysinfo`（落到 collect basic）、`help`、`sleep`、`kill`；`download` 输出与 Windows/Python 一致的 JSON 头并修正失败状态码；文件页「打包下载目录」改用 Android `grab path=` 语义并由服务端 `grab_android` 保存/解压 zip；默认工作目录改为应用专属外部目录（Android 11+ 可写），避免 /sdcard 根目录 EPERM。
  - 真机验证：手机联网后使用公网 `payload.x5m.pro:18443` 直连生产服务端（不再依赖 PC 隧道），生产面板显示公网 IP 会话；通过生产 API 验证 `help`、`shell`、`sysinfo`、`collect scope=apps` 全部成功返回。

## 1.3.8

- **1.3.6 全面审计中严重度修复批次**：
  - 服务端：HTTP/DNS/TCP 未认证握手不再提前刷新 last_seen/alive，首帧 AEAD 解密成功后才激活；`_on_result` 校验任务归属与终态幂等；`task()` 与 `_take_tasks` 共用会话锁消除双投递；TCP 无连接时 send 返回 False 不再错误堆 outbox；内存 meta 与落库一样按 16KB 截断；DNS 单响应分页上限 16→64（51200B 截断修复，客户端同步）；Registry 重复 id 覆盖/remove 时关闭旧连接；DNS 新建会话先 alive=False。
  - Python：`proc.py` 独立子进程泵 + 真实超时 kill；relay_parent 重连不叠加监听；无 fontconfig cache 时 state 按 build tag 隔离；xfer 超时清理 manager 任务/PUT 失败清理临时文件；hotcfg kill_date 到点立即停机、endpoints patch 重新 augment mesh；EndpointPool.update 保留相同端点健康/冷却状态；systemd unpersist 不再 `--now` 误杀自身；HTTPS 自签更新下载可用（完整性仍由 manifest HMAC+sha256 校验）；inband seq 0 可重启重下并清理旧文件；Windows 管道终端遵从 shell 请求（powershell/pwsh/bash/cmd）。
  - C#：TCP 一律走 SessionLoop（tcp+beacon 不再失能）；xfer 各超时分支清理 `_xfers`，PUT 失败清理 `.yjpart/.json`；自适应计划正确识别「失败/无法/不支持」等结果，UHook 不再无条件 applied；/update 复制或拉起失败时恢复旧目标且不写 UpdatedFrom（不再假 done），成功启动后清理 `.new`；inband seq 0 重置；同名并发构建全局串行；加壳失败显式报错，不再把 DLL 改名 exe 当成功交付。
  - 管理面：`/api/v2/builds` 支持 reuse_build 并透传完整 spec 给 oneliner；Android builder 复用 build_id；UpdateManager 更新状态/票据落盘 `updates.json`，重启不失效；CLI `term status` 修正、`config` 支持 rhythm/endpoints/relay_parents/kill_date/force_reconnect、`xfer get` local 真正下载到本地路径。
  - 真机验证：华为 nova 7 Pro 5G（Android 12）成功安装 APK、上线 TCP 会话、执行 shell/ls，并完成一次真实的签名 manifest 校验 → 下载 → PackageInstaller 安装 → 重新上线报告 `updated_from` → 服务端 `done` 的热更新全链路；同时补上 Android 8+ 必需的 `REQUEST_INSTALL_PACKAGES` 清单权限。

## 1.3.7

- **1.3.6 全面审计高优先级修复批次**：
  - H6 Linux `.pyz` 补入 `yitian/implant/post.py`（正式包 loot 不再 ModuleNotFoundError），mkpayload 同步。
  - H1 服务端 `TeamServer.send` 在 `sess.io_lock` 内完成 seal+send，避免并发线程密文序号与写 socket 顺序脱钩；v4 通道接收端增加未来序号窗口（legacy Python 保持仅回看，由发送端串行保证顺序）。
  - H2 HTTP 未认证握手新建的 Session 先 `alive=False`，不占存活会话容量；首帧加密验证经 core.handle touch 后才 alive。
  - H3 `Store.requeue_sent()`：REGISTER 时无条件把所有 SENT 未回结果任务退回待发（含 HTTP/DNS，快速重连不再卡死）；TCP/relay 立即补投，拉模式下次 POLL 取。
  - H4 rekey 迁移 `tasks.session_id`（`Store.migrate_session`）与 relay 子会话 `parent_id`（`Registry.migrate_parent`）。
  - H5 Python 组合 patch：rhythm 分支以当前 agent.sleep/jitter 补齐未在 rhythm 块中出现的值，`sleep:30,jitter:10,rhythm` 不再被旧 rhythm 值回滚；拆出 `_merge_rhythm_patch`。
  - H7 C# TLS1.2 改用 `(SecurityProtocolType)3072`，兼容真实 .NET 4.0 引用集。
  - H8 桌面鼠标：移除 SetCursorPos 后错误的 ABS MOVE（不再把多屏光标改写到主屏）；`mouse_button` 带 x/y 时先移动坐标；保留按所选 monitor Bounds 归一化。
  - 本轮另修复 真实父故障唤醒（watchdog set `_wake`）、组合键 keybd_event 时序（Shift+B 真实验证）、token bucket、控制台传输/运维/PTY UI、CLI 新子命令（v1.3.4–1.3.6 已发布）。

## 1.3.6

- **组合键注入加固 + 传输/运维/PTY 控制台 UI 优化**：
  - C# `YjDesk.Key` 改用 `keybd_event` 并给按键 down/up 8ms 间隔、Unicode 每字符 2ms，修饰键使用 Left Ctrl/Alt/Shift 虚拟键；`tests/test_desk_input.py` 真实验证 Unicode 文本、普通虚拟键 `VK_B`、Backspace、组合键 `Shift+B` 产生大写 B、组合键后 Unicode 继续正常。
  - 控制台「传输」页重做为双卡片 GET/PUT：独立字段、loot 文件下拉、gzip/raw、PUT 限速、进度条、实时百分比与 wire/raw 字节、状态/保存路径/错误，完成 GET 自动刷新 loot 文件列表。
  - 「运维」页重做为卡片仪表：热更新（payload/url/inband、update_id/stage/error 轮询）、热配置读取/应用、画像风险徽标/标签/系统/权限/安全产品/对抗计划/持久化建议结构化展示 + 原始 JSON 折叠。
  - PTY 页面样式优化，新增连接状态徽标与等宽滚动屏。
  - 新增 `console.css` 作用域样式，适配窄屏；`console-core.js` 接入 `opsTabChange`。

## 1.3.5

- **CLI 新功能子命令补齐**：新增 `config <session> [--sleep N --jitter N] [--wake]`（GET/PATCH/wake）、`xfer get|put <session> <remote> [local] [--enc]`（轮询进度）、`term open|input|close|list|status`（REST 操作）、`desk open|input|tune|close|status`（REST 操作）；此前已有 `update`、`profile`、`gen --endpoints/--rhythm/--mesh/...`。至此控制台/CLI 的新功能接入缺口补齐。

## 1.3.4

- **剩余审计项收尾**：
  - 真实断链换父修复：Python RX 看门狗在 read_loop 因 ConnectionReset 死亡时立即 shutdown/close transport 并 set `_wake`，解除主循环阻塞；实测杀掉中间父 B 后 C 自动通过 A relay 以新会话重新上线（`tests/test_mesh.py` 已恢复真实换父断言）。
  - 输入注入真实验证：C# 键盘改用 `keybd_event` 虚拟键路径（解决 SendInput scancode 兼容问题）；新增 `tests/test_desk_input.py`：临时 TopMost WinForms 文本框窗口，API `/api/desk/input` 注入 `你好abc` 与后续 `X`，窗口实际收到 `你好abcX`；鼠标移动/滚轮 API 验证。新增 `tests/test_desk_ui.py`：Node VM 模拟 DOM 验证 console-desk.js open/frame 渲染/input/close。
  - 永久 token 防滥用：`/b/<token>` 增加每 token 令牌桶（burst=2、持续 1.25 次/秒、内存表上限与过期清理），超限返回 429 + Retry-After，保留正常连续两次使用。
  - 控制台接入补齐：新增「PTY」标签页（REST/WS 终端）、「传输」标签页（xfer get/put 与进度）、「运维」标签页（热更新、sleep/jitter 热配置、profile 画像）；新增 `console-ops.js` 并接入资产白名单与 WS 事件；构建表单已支持 endpoints/rhythm/mesh/adaptive。
  - CLI 已支持新构建字段、update/profile；更完整的 term/desk/config/xfer CLI 仍未全部交互化（REST/Web 入口可用）。当前 48 套件。

## 1.3.3

- **1.3.2 审计修复批次（H1–H6 / M1、M2、M4–M8 / L1–L3 / 接入补齐）**：
  - H1：`Rhythm.max_delay_bound()` 统一计算 idle_backoff / active_hours / gate 上界；Python watchdog、session 收包自检、TcpTransport 读超时全部改用策略上界，避免高级节律被基础 sleep 阈值误杀。
  - H2：Python/C# mesh 候选自过滤改为 `(host∈本机地址, port==relay_port)` 才视为自身，同端口不同主机可正常成为父节点；UDP 应答同端口不再误丢。
  - H3：`BuildSpec` 接收并保存 `rhythm`（同步顶层 sleep/jitter）；Linux/C# builder 透传；C# `Cfg.RhythmJson` 在 InitRuntime 解析为初始节律策略。
  - H4：`linux_builder._zipapp` 补入 `yitian/common/config.py`，正式 Linux 包 relay_parents 不再 ImportError。
  - H5：Python 修复：`restore_cfg` 启动恢复 endpoints/relay_parents；rhythm 的 sleep/jitter 不再被旧值覆盖；rhythm 部分更新按块合并保留原策略；endpoints 全非法严格 rejected；endpoints 热更新先回执再关闭 transport 并触发外层重连（beacon 同样退出旧轮询）。
  - H6：Python 端点连接失败改为 0.5–1.5s 短抖动快速切下一个，不等待长 backoff；HTTP 非 200 显式抛 ConnectionError，DNS/HTTP 失败会退出旧 transport 重选。
  - M1：更新默认基址 `https_port>0` 时使用 `https://`。
  - M2：Python systemd 更新通过目标目录 `.yj_updated_from` 标记让新进程 REGISTER 带 updated_from，服务端可闭环 done。
  - M4：C# Xfer get 成功/终止清理 `_xfers`，不再永久泄漏。
  - M5：桌面按当前选中 monitor 的 Bounds 归一化鼠标坐标，多屏不偏。
  - M6：C# 仅热更 relay_parents 时保留 `_statePatch["endpoints"]` 已有端点。
  - M7：C# 终端 stdin 改为异步队列 + 独立 writer 线程，读线程不再被满管道卡死，关闭清理唤醒 writer。
  - M8：Python relay_info 上报真实 load；移除启动同步 collect，发现统一走后台 serve_forever，避免与常驻发现抢 UDP 端口；relay_parents 刷新保留已发现候选。
  - L1/L2/L3：C# sleep jitter 收敛到 90；FromRawList 缺 port 拒绝不再默认 1；profile 加入 Python/C# help 与 console 命令面板。
  - `/api/v2/commands` 改读 `executor.py` 与 `YjExecutorCore.cs`，命令自省恢复（CS 95 / PY 28 / 合并 97，含 profile）。
  - 接入：控制台构建表单新增 endpoints/rhythm/mesh 高级 JSON 与 C# auto_ops_level（safe/full/adaptive）；CLI `gen` 新增 --endpoints/--rhythm/--mesh/--evasion/--auto-ops/--auto-ops-level，新增 `update`、`profile` 子命令；`_tri_check` 补入审计缺失的 18 个关键文件。新增 `tests/test_audit_fixes.py`。当前 46 套件。
  - 仍未处理：Phase2（用户放弃）、Android 真机构建验证、真实中间父退出后的自动换父回归、无限 token CPU 滥用治理、按用户决定放弃/暂缓。

## 1.3.2

- **收尾：C#/Python UDP 发现与断链看门狗**：C# `YjConfig` 内嵌 discovery port/interval/timeout；`YjMesh` 新增常驻 UDP 发现线程：HKDF(`yitian-relay-v1`)+HMAC `probe` 8 字节 tag，广播 `YJR1+tag+nonce`，作为父节点回 `YJA1+tag+nonce+port/load/max_children`，收集应答按 host/port 去重后动态刷新 EndpointPool（保留静态/运行时候选）。Python `MeshDiscovery.serve_forever` 常驻 responder/prober，`start_discovery(agent)` 在 Agent 初始化时后台启动，新候选实时刷新端点池。新增 `implant/watchdog.py`：会话读线程入站静默超过 `max(12, sleep*4+5)` 秒时主动 shutdown+close transport 触发候选父重选；TcpTransport.close 增加 shutdown 解除阻塞 recv。`tests/test_mesh.py` 新增 Python/C# UDP responder 真实收包应答验证。说明：真实杀死中间父后的端到端自动换父在 Windows 本地回归仍会停留在旧 relay 会话（看门狗/平台 socket 行为未完全闭环），目前仍只验证候选池故障调度，不宣称该回归通过。

## 1.3.1

- **收尾：inband update_chunk + Android 热更新**：服务端 `POST /api/update` 支持 `inband=true`（无需 url_base），`UpdateManager` 建立 manifest/签名记录后通过 `MSG_CONTROL update_chunk{update_id,seq,last,data}` ≤64KB 分块推送；C# `YjUpdate` 增加 UpdateInband 状态机（manifest 同步初始化避免首块竞态，校验 seq/size/sha256，写 `.yj_upd_*.part` 后复用 `.new` 中继替换重启）；Python `hotupdate` 增加 `handle_update_chunk`（内存外落盘、seq 校验、末块后 `_verify_apply` 同路径应用）；两者均支持无 url_base 的带内更新。Android 新增 `Updater.java`/`UpdateReceiver.java`：Recon caps 上报 `update`，支持 HTTPS 下载或带内分块、HKDF/HMAC manifest 验签、SHA-256/size 校验、PackageInstaller 全量安装会话 + PendingIntent 广播（拉起系统确认界面/失败回报），安装前持久 pending_uid，新进程启动读取并 REGISTER `updated_from`；manifest 注册 UpdateReceiver。新增 `tests/test_inband.py` 验证无 url_base 经 update_chunk 更新 Python 与 Windows C# 真载荷、同会话新进程、目标 sha256 更新。**说明**：Android 轨为按既定 JDK/Android API 源码实现，当前环境无 Android SDK/真机，未做 javac/d8/真机安装实测；仍遵循 PackageInstaller 用户确认机制。当前 45 套件。

## 1.3.0

- **Python 载荷热更新闭环**：新增 `implant/hotupdate.py` 与 `ops_common.update_target()`：优先定位 systemd unit/cron/shellrc 实际持久化目标，否则回退当前脚本/.pyz；控制 `action=update` 后台执行，校验 target_build_id/lang/platform/arch 与 HKDF(`yitian-update-v1`)+HMAC manifest；urllib GET 下载支持 Range 简单断点、15s 超时、1/3/5s 重试，临时文件 `.yj_upd_<uid>.part` 落在目标同目录；校验 size/sha256/sig 任一失败删除临时并回 `verify_failed`，旧进程继续运行；通过后备份 `<target>.yjbak`、保持原 mode、`os.replace` 原子替换；释放单实例锁（POSIX flock / Windows Mutex handle），systemd 监管下退出让 Restart 拉起，否则用原解释器 `start_new_session` 拉起目标并注入 `YJ_UPDATED_FROM`，新进程 REGISTER 带 `updated_from` 标记服务端 done；重启失败尝试用 bak 回滚并回 failed。Python 载荷上报 `update` cap；打包清单同步。新增 `tests/test_pyupdate.py`：真实 .pyz v1 上线 → 同 build/token 构建 v2 → `/api/update` → 同 session_id 新进程上线、目标 sha 更新、bak 保留、shell 成功。**未做**：Android PackageInstaller 更新、inband `update_chunk` 备选模式。当前 44 套件。

## 1.2.9

- **控制台实时桌面前端**：新增 `console-desk.js` 与「桌面」标签页；WS `desk_frame` 以 `data:image/jpeg;base64` 实时刷新 `<img>`，显示流/分辨率/帧号状态；支持 fps/quality/max_width 下拉自动 `/api/desk/tune`；鼠标移动（45ms 节流）、左右中键按下/抬起、滚轮和键盘 keydown/keyup（Ctrl/Alt/Shift/Win 修饰）归一化坐标经 `/api/desk/input` 注入，Unicode 文本输入框 Enter 发送；离开桌面标签或切换会话自动关闭旧流；开始/停止按钮与错误提示。`console_assets.py` 白名单加入新脚本，`console-core.js`/`console-boot.js` 接入标签、会话与 WS 事件。至此 规格的服务端、C# 载荷与前端闭环完成。

## 1.2.8

- **实时桌面 / 远程输入（服务端 + C#）**：新增 `server/desk.py`（DeskSession 注册 `sess.streams`、接收 JPEG 帧、保留最新帧、`desk_frame/desk_info/desk_status/desk_error/desk_close` 广播）与 `api/routes_desk.py`（`POST /api/desk/open|tune|input|close`、`GET /api/desk/<stream>`），仅允许 TCP/relay 且 cap 含 `desktop`。C# 新增 `YjDesk.cs`：WinForms `Screen/SystemInformation.VirtualScreen` 抓屏，`Graphics.CopyFromScreen` + 高质量缩放 + JPEG 编码质量30–90、max_width320–3840、fps0.2–10；后台线程按节拍发 `frame`，支持 `tune` 动态改 fps/quality/max_width、`close` 停止；`SendInput` 实现鼠标移动/按键/滚轮与键盘/Unicode 输入（`mouse_move/mouse_button/mouse_click/mouse_wheel/key/key_press/text`）；C# 上报 `desktop` cap，断线清理桌面线程；新增 `tests/test_desk.py` 验证 Windows 真 C# 连续 JPEG 帧、info、tune 缩放、close 清理与旧载荷/HTTP 409。**未做**：控制台 Web 实时 `<img>`/输入前端、Python 轨桌面流（按规格为可选/仅 C# 声明）。当前 43 套件。

## 1.2.7

- **收尾：C# mesh/relay + UDP 发现 + relay_parents**：C# 新增 `YjMesh.cs`，生成配置内嵌 `MeshMode/RelayPort/MeshParentCandidates`，EndpointPool 按 `auto/relay_only` 自动追加/替换候选父；父节点监听 `RelayPort`，子连接原始字节封装 `MSG_RELAY open/data/close` 上行，下行数据写入子 socket，连接断开关闭旧子连接，`max_children` 限流；REGISTER 上报 `relay{port,addrs,load,max_children,max_hops,can_relay}`。Python 新增 UDP 发现 `YJR1/YJA1` 报文、`relay_key=HKDF(psk, info=yitian-relay-v1)` 标签、nonce/port/load/maxchildren 解析、广播探测与应答收集；`relay_only/prefer_relay` 时自动收集发现候选，广播来源过滤自身。运行时 patch 支持 `relay_parents`/`parent_candidates`：Python 更新 cfg.mesh 并刷新端点池，C# 校验并保存运行时候选到 EndpointPool。`tests/test_mesh.py` 扩展：UDP 报文闭环/错标签，以及 Windows 真 C# 父 A 监听 + 子 B `relay_only` 经 A 上线并执行 shell。C# 载荷发现使用静态候选 + 推荐（未实现 C# UDP 广播 responder）。当前 42 套件。

## 1.2.6

- **P2P mesh（Python 轨静态候选/多跳）**：`BuildSpec.mesh` 规范化（mode off/auto/relay_only、parent_candidates≤16、max_hops、max_children、discovery 配置保留）；新增 `implant/mesh.py` 将候选父转为 TCP 端点，`auto` 直连优先失败后走候选、`relay_only` 只走候选；REGISTER 上报 `relay{port,addrs,load,max_children,max_hops,can_relay}`。父节点 `relay_parent.py` 增加子连接上限。服务端 `RelayPipe` 计算并保存 `relay_depth`，校验最大跳数、父容量与祖先环；新增 `GET /api/sessions/<id>/relay_candidates` 与 `GET /api/topology`。新增 `tests/test_mesh.py` 验证三节点 S←A←B←C 多跳上线、经 C 执行 shell、拓扑/候选 API 与候选池故障改选。**未做**：UDP 发现、C# 载荷 mesh/relay、C# 候选发现、运行时 relay_parents 下发、真实中间父离线后的在线切换回归（仅验证候选池调度）。当前 42 套件。

## 1.2.5

- **环境自适应对抗（服务端 + Python/C# 画像）**：新增 `common/secprod.py`（安全产品进程名表，大小写不敏感）、`implant/envprobe.py`（Linux `/proc`、Windows Python ctypes/tasklist，上报 OS/权限/域/硬件/电池/空闲/VM/调试器/进程/安全产品）、`server/adaptive.py`（`classify` 标签、`advise` 风险/ops_plan/persistence/notes 启发式建议）。REGISTER 接受 `env`/`env_json`，写入 `meta.env/tags/advice`，新增 `GET /api/sessions/<id>/profile`；`REGISTER_ACK` 对 caps 含 `adaptive` 的载荷返回 `ops_plan/persist_plan`。C# 新增 `YjEnv.cs`（收集画像、`profile` 命令）与 `YjAdaptive.cs`（adaptive 级别跳过全量 AutoOps、按 ops_plan 调既有 `unhook/amsi/etw/pebmask/mask/syscall` 等函数并回执 `ops_plan_report`）。Python 新增 `profile` 命令。新增 `tests/test_adaptive.py`（规则单测 + Python/C# 真载荷注册画像与 profile 命令）。`auto_ops_level` 默认仍 `full`；Phase2 持久化计划目前仅建议并回执 `persist_plan`，未自动改写驻留。当前 41 套件。

## 1.2.4

- **修复 固定命令指向服务器 IP 而非域名**：`_public_base(h)` 在未显式配置 `public_host` 时读取浏览器请求的 `Host` 与 `X-Forwarded-Proto`（缺失时参考 `Origin`），因此经 Caddy/反代访问 `https://c2.example.com/console` 时固定命令使用 `https://c2.example.com/b/<token>`，不再落到内网/公网 IP；显式配置 `public_host` 仍最高优先级。

## 1.2.3

- **热更新（服务端 + C# 轨道）**：`POST /api/builds` 支持 `reuse_build`（旧 build hex 或 name）复用同一 `build_id/build_token` 重建新包；新增 `server/updates.py`（HKDF `yitian-update-v1` 派生更新密钥、manifest HMAC-SHA256、`/u/<ticket>` 1 小时可重复下载票据、状态跟踪）与 `api/routes_update.py`（`POST/GET /api/update`、`GET /api/update/<id>`、免鉴权 `/u/<ticket>`）。C# 新增 `YjUpdate.cs` 和 `YjProgram` `/update <target> <oldpid> <uid>` 中继：上报 `update` cap、验签/大小/sha256 校验、15s 超时与 1/3/5s 重试下载、目标同目录 `.yj_upd_*.part`、备份 `.yjbak`、写 `target.new` 后由新进程等旧 PID 退出复制替换并重启，REGISTER 携带 `updated_from` 标记 done。`tests/test_update.py` 验证 Windows 真 C# 同会话升级、复用身份、篡改验签失败、过期票据、旧载荷 409。**未做**：Python 载荷热更新、Android 热更新、inband `update_chunk` 备选模式。当前 40 套件。

## 1.2.2

- **分块传输 / 断点续传 / gzip（服务端 + Python/C# 轨道）**：新增 `server/xfer.py`+`xfer_types.py`、`api/routes_xfer.py`（`/api/xfer/get|put|cancel|list|status`）；`MSG_STREAM` 新增 `kind=xfer` 的 open/meta/chunk/ack/end/done/resume/cancel 状态机，64KB 默认分块、逐块 CRC32+长度校验、gzip 压缩（不可压缩块回退 raw）、stop-and-wait ack、rate_kbps 限速、GET 落 `loot/.xfer` 临时文件校验后原子移入 loot、PUT 写目标 `.yjpart.<id>` 校验后原子落盘、失败/取消清理、连接重连 `resume(next_offset)`。C# 新增 `YjXfer.cs`（GZipStream+CRC32+FileStream），Python 新增 `implant/xfer.py`（POSIX/Windows 通用），上报 `xfer` cap 并加入打包清单；旧 `download/upload` 命令保持不变。新增 `tests/test_xfer.py`（Windows C# / Linux Python E2E；当前 39 套件）。说明：传输持久化状态文件已写入 `.xfer/*.json`/`.yjpart.*.json`，服务端进程重启后的自动恢复尚未实现（连接级重连续传已支持）。

## 1.2.1

- **精简 固定命令 UI**：回应「UI 太乱」反馈，删掉「落盘版」「certutil 备用」按钮与说明块；固定区域只保留一行等宽命令 + 一个小「复制」按钮，不再占大块高度。手动「生成载荷」的结果区不再重复显示第二份一行命令/说明；仅在选择/修改完成后刷新固定命令，不再每个按键都请求，界面不抖动。测试同步锁定精简后的 DOM/JS。

## 1.2.0

- **控制台改为固定展示一行命令**：移除「生成一行命令（目标机触发构建）」按钮与 `doBootstrap`；构建面板底部固定显示当前表单对应的长期可用命令，登录后自动加载，切换预设或修改语言/主机/端口/模式等字段时自动刷新并保持同一条命令；支持复制主命令、落盘版、certutil 备用。服务端 `create_token` 对相同 `(spec,lang,name)` 的永久 token 幂等复用，避免刷新/重载生成重复记录并保证链接固定。新增幂等与前端接线回归断言。

## 1.1.9

- **历史限时链接一并转为永久可用**：`Store` 启动迁移把 `bootstrap_tokens` 旧行的 `exp/left` 统一改为 `0/-1` 并清空 `in_flight`，因此 1.1.8 之前已经发出去的 `/b/<token>` 一行命令也永久有效、不限次数，用户无需重新生成；新增迁移回归断言。

## 1.1.8

- **一行命令改为长期有效、不限次数**：按用户要求移除默认 30 分钟/1 次限制。`bootstrap_tokens` 新记录使用 `exp=0`（永不过期）与 `left=-1`（无限次）；`bootstrap_claim/finish` 支持无限 token 且保留旧有限 token 的兼容判定；并发占用、构建失败/断连回滚语义不变。`/api/bootstrap`、`/api/builds`、`/api/share` 返回的 `ttl/uses/share_ttl/share_uses/expires_at` 统一为 0 并带 `permanent/unlimited=true`，旧调用方传入的 ttl/uses 不再生效。控制台文案改为「长期有效、不过期 / 不限使用次数」。`tests/test_bootstrap.py` 增加同 token 重复使用、传旧限制参数仍永久、失败/断连后无限次数保持的断言。

## 1.1.7

- **修复控制台登录页脚本 401（1.1.6 线上故障）**：`operator._dispatch` 的免鉴权静态资源判断只列了旧的 `/console.css`、`/console.js`，而 `console.html` 已改为加载 5 个拆分脚本 `/console-core.js`、`/console-commands.js`、`/console-files.js`、`/console-build.js`、`/console-boot.js`，导致浏览器拿到登录页 HTML 后全部脚本 401，登录按钮逻辑不存在。现统一由 `console_assets.is_console_path()` 判断，补齐 `tests/test_api.py` 对全部静态资源的 200 断言。

## 1.1.6

- **交互式终端（服务端 + Python/C# 载荷）**：新增 `server/term.py`（TermSession/TermManager、256KB 回放环、term_data/term_exit/term_error 事件）与 `api/routes_term.py`（`/api/term/open|input|resize|signal|close`、列表与回放查询；HTTP/DNS 或无 `pty` cap 的旧载荷返回 409，未知会话 404）。C# 新增 `YjTerm.cs`：`cmd/powershell/pwsh` 原始 stdio 字节流、25ms/16KB 合并、序列号、退出码、signal/close/连接断开清理进程树；上报 `pty` cap。Python 新增 `implant/term.py`：POSIX PTY（bash/sh 回退、TIOCSWINSZ、Ctrl-C/EOF、进程组回收）与 Windows 重定向管道回退，并入 linux_builder/mkpayload 打包清单。新增 `tests/test_term.py`（Windows 真 C# 与 Linux Python PTY E2E；当前 38 套件）。

## 1.1.5

- **一行命令现构建（替换载荷 `/dl/` 上线命令）**：新增 `server/bootstrap.py`、`api/routes_bootstrap.py` 与 SQLite `bootstrap_tokens` 表。`POST /api/bootstrap` 只保存构建模板（含 ttl/uses/name/lang 校验），返回 `http://<base>/b/<token>` 的 Linux / PowerShell / certutil / adb 模板；目标机 `GET /b/<token>` 时才调用对应 builder 现生成全新 build_id，流式发送成功后删除服务器产物、保留 build 记录；并发占用返回 409+Retry-After，构建失败/客户端断开回滚 left 并清理产物。`/api/builds` 与 `/api/share` 的 `oneliner*` 改为 `/b/`；旧 `/dl/` 保留给普通文件分享；支持 `public_host` 带 scheme。控制台新增「生成一行命令（目标机触发构建）」按钮。新增 `tests/test_bootstrap.py`（当前 37 套件）。

## 1.1.4

- **多端点自动切换（Python + 服务端 + C# 轨）**：`common/endpoints.py` 端点规范化；`BuildSpec.endpoints` 透传（补齐 `resolver/resolver_port` 保存与 mkpayload 透传，避免默认 endpoint 覆盖顶层值把 DNS 打到 53）；Python `implant/endpoints.py` EndpointPool；服务端写入 `meta.active_endpoint`。C# 新增 `YjEndpoints.cs`（优先级/失败指数冷却/全冷却等待），`cs_builder` 生成 `Cfg.Endpoints`，Agent 按端点建传输、连接失败切换、断线同端点重试一次后再切、REGISTER 上报 `caps/endpoint`；热更新 `endpoints` 时先回执再在回执后切换，并持久化。修复 C# HTTP 轮询 sid3 派生与 HTTP 非 200 静默成功；HTTP API 实现 `do_PATCH` 让 的 PATCH 路由可达。
- **运行时热配置（C# 轨）**：新增 `YjJson.cs`（轻量 JSON + 规范化序列化 + `RuntimeStore`）与 `YjAgentRuntime.cs`；支持 `MSG_CONTROL` 的 `config/wake`，逐键校验 `sleep/jitter/rhythm/kill_date/endpoints`，重复 seq 幂等，回执 `MSG_EVENT config_ack/wake_ack`；状态文件使用 HKDF+HMAC-SHA256 保护、原子写、重启后覆盖内嵌配置（与 Python `state.py` 跨端互验 MAC）；`sleep` 任务改走运行时 Rhythm 并即时唤醒。
- **自适应节律（C# 轨）**：新增 `YjRhythm.cs`，实现 upper/two_sided/gaussian、idle_backoff、active_hours（含跨午夜）、startup_delay、user_gate（GetLastInputInfo）、power_gate（GetSystemPowerStatus）；session PING / beacon POLL / REGISTER 带 `next`，REGISTER 带 `caps/rhythm`；看门狗与 TCP 读超时随节律上界调整，所有长等待走可中断 `SleepGate`。新增 `tests/test_cs_runtime.py`（C# 实机：端点故障切换、PATCH/ack、非法拒绝、idle_backoff、wake、热更新端点、重启持久化）。**未做**：完整组网。

## 1.1.3

- **已知问题修复（部分）**：`RelayPipe.wait` 去掉 3600s 超时硬摘活会话（循环等 close 或会话已死）；`_on_register` 不再让 REGISTER 的 parent 覆盖 relay 管道确定的 parent_id。
- **文档收敛**（不升版本）：删除 `docs/INDEX.md`、`docs/tools-inventory.md`、`docs/benchmarks.md`、
  `docs/adr/`、`docs/manual/`（11 章）与 `RELEASE_CHECKLIST.md`；统一为 `README.md` + `CHANGELOG.md` +
  `SECURITY.md` + `CONTRIBUTING.md`（合并发布流程与 tools 约定）+ `docs/manual.md`（单文件完整手册，
  含基准附录）+ `docs/api-v2.md` + `docs/architecture.md`（合并 ADR 0001/0002）。
- 120s 基准结果移至 `tests/bench/results/1.0.8_120s.json`；`quality_gate.py` 版本口径检查改读
  `docs/manual.md` 与 `docs/architecture.md`。版本号保持 1.1.2。
- **载荷增强（地基，Python + 服务端）**：`spec/protocol.json` 新增 `MSG_EVENT=12`（三端生成物同步）；
  Session `caps()`/`next_beat_s` + meta 统一 JSON（16KB、兼容旧 `str(dict)` 恢复）；`core` 新增
  `send_control`、`MSG_EVENT`/`MSG_CONTROL` 分派与 `_note_beat`，`_restore_sessions`/relay 分支外移保持复杂度门禁；
  新增 `server/events.py`、`meta.py`、`relay_route.py`、`api/routes_ops.py`（`GET/PATCH /api/sessions/<id>/config`、
  `POST /api/sessions/<id>/wake`，无 `hotcfg` cap 返回 409）；路由改表驱动。
  Python：新增 `implant/rhythm.py`（upper/two_sided/gaussian、空闲退避、活跃时段含跨午夜、用户/电源门控）、
  `state.py`（HMAC 状态覆盖）、`hotcfg.py`（校验/应用/持久化/config_ack）、`relay_parent.py`（从 agent_core 拆出）；
  Agent 上送 `caps/rhythm/next`、可中断等待、空闲计数、响应 REGISTER_ACK 的 sleep/jitter/rhythm；Executor `sleep`
  命令真正生效；`Registry.sweep`/`requeue_stale` 按 `next_beat_s` 放宽判活。新增 `tests/test_rhythm_hotcfg.py`（34 套件）。
  **未完成**：C#/Java 侧 对应实现，以及 全部功能。


## 1.1.2

「分层解耦与架构梳理」批：消除全部模块级循环依赖，落地四层架构文档与自动门禁。

### 架构分层（新增文档与门禁）
- 新增 `docs/architecture.md`：四层模型（L1 common 内核 → L2 域服务 → L3 api/cli/agent 适配 → L4 控制台/tools/tests）、
  模块地图、关键调用链（v4 握手、管理面请求、任务下发、投递生成、能力包加载）与架构债务清单。
- 新增 `docs/architecture.md`（Accepted）：分层决策、允许的函数内延迟 import、拆环记录、遗留债务。
- 新增 `tools/arch_check.py`（纯标准库 AST）：校验 R1 common 不反向依赖上层 / R2 implant 不依赖 server /
  R3 server 域层不依赖 api 适配层 / R4 implant 子模块不依赖门面 agent / R5 模块级 import 无环；
  已接入 CI `quality gates`。
- 新增 `tests/test_architecture.py`（第 **33** 个套件）：当前依赖图通过 + 合成环可被检测 + 新拆模块纳入检查。

### 解耦动作（模块级循环 3 组 → 0）
- **implant agent 环（4 模块）**：新增 `yitian/implant/runtime.py` 承载 `CHUNK/READ_TIMEOUT/cfg_int/
  _render_help/HELP_TEXT`；`transports.py`/`executor.py`/`agent_core.py` 改依赖 runtime，不再反向 import
  `agent`；`agent.py` 1873 → 113 行薄门面；子模块可直接 import（不再依赖门面预先初始化）。
- **ops 环（6 模块）**：新增 `ops_common.py`（持久化标记/`_run`/`_mark`/`_bid_tag`/`_RUN_NAME_POOL`/unit
  目标解析等叶子共享）、`ops_persist.py`（`persist` 编排，auto 再拆 `_persist_auto_win/_persist_auto_unix`）；
  `ops.py` 1783 → 31 行纯兼容门面；`ops_win/ops_linux/ops_lifecycle/ops_hide/ops_spread` 只依赖
  `ops_common` 或单向依赖；`repair_missing` 对 `persist` 使用函数内延迟 import。
- **cs_builder ↔ cs_packer 环**：新增 `server/cs_toolchain.py`（csc/mcs 候选与官方引用程序集定位、
  `find_csc/find_refs`）；两模块均只依赖它，`cs_builder` 仍重导出旧符号保持测试/调用兼容。
- 依赖图基线：**80 个模块、0 个模块级循环、arch check OK**；质量棘轮存量热点 31 → 30。

### 版本
- 按进位规则 1.1.1 → 1.1.2（单次 +1）；README/SECURITY/benchmarks/manual/CHANGELOG 版本口径同步；
  测试 32 → 33 套件。

## 1.1.1

「复杂度清偿与遗留巨石拆分」批（第三批）。

### 高复杂度函数清偿（quality_gate 存量 33 → 31）
- `yitian/implant/ops_lifecycle.py::unpersist`（62）→ 拆为 8 个 `_u_*` 持久化回滚辅助 +
  `_unpersist_ok_keys/_unpersist_remaining/_unpersist_save`，`unpersist` 仅做编排（所有新函数 ≤20）；
- `yitian/server/listeners/dns.py::DnsListener._handle`（61）→ 拆为 `_lookup_session`、
  `_dns_fetch_page`、`_dns_collect`、`_dns_handshake`、`_dns_find_or_create`、
  `_dns_lookup_existing`、`_dns_create_session`、`_dns_data`（全部 ≤20）；
- `yitian/server/api/routes_files.py::FileRoutesMixin._route_files`（87）→ 路由分发器 +
  `_route_loot_list/_route_loot_item/_route_bait_delete/_route_payload_item/_route_payload_list/
  _route_deliver_kinds/_route_bait_list/_route_share/_route_transfer` 辅助；
  `_ls/_upload` 移至 `routes_files_upload.py`（`FileUploadMixin`），`routes_files.py` 555 → 425 行。
- 剩余存量热点（`_route_v2` 52、`build_iso` 52、`OperatorAPI.start` 51、`validate_config` 49、
  `_route_core` 47、`HttpListener.handle_request` 47、`persist_alive` 46 等，共 31 个）仍冻结在
  `tools/quality_baseline.json`，待后续按优先级继续清偿。

### console.js 拆分 + JS 静态门禁
- `console.js`（2,965 行）→ 5 个按加载顺序外链的经典脚本：`console-core.js`（807）、
  `console-commands.js`（683）、`console-files.js`（488）、`console-build.js`（552）、
  `console-boot.js`（436）；`console.html` 改为 5 个 `<script src>`；`console_assets.py` 资源表同步；
  删除旧 `console.js`。
- 新增 `tools/js_lint.py`：`node --check` 每个 JS 文件 + 校验资源表与 HTML 引用一致、无内联脚本正文；
  已接入 CI `quality gates`；本地 `node --check` 5 个文件全通过。
- `tests/test_sizes.py` 改为合并读取全部 `console-*.js`；`tools/_tri_check.py` 文件清单同步。

### C# 千行文件拆分（partial class）
- `YjEvasionMemory.cs` 1,875 → `YjEvasionMemory.cs`（907）+ `YjEvasionMemoryPart2.cs`（984）；
- `YjEvasionDeep.cs` 1,395 → `YjEvasionDeep.cs`（551）+ `YjEvasionDeepPart2.cs`（859）；
- `YjEvasionCred.cs` 1,231 → `YjEvasionCred.cs`（573）+ `YjEvasionCredPart2.cs`（673）；
- 三个类均改 `public static partial class`，成员边界处拆分，`cs_builder.py` 编译清单加入新文件；
  真 csc.exe 编译 + 加壳构建通过。

### 版本
- 本批工作期间保持 1.1.0 未动，全部代码/文档/测试完成后一次性升至 1.1.1。

## 1.1.0

「质量门禁加严与测试扩面」批（第二批）。

### 测试扩面（28 → 32 套件）
- 新增 `tests/test_delivery_unit.py`：delivery 包 19 种外壳全部用假 exe 生成并校验非空产物、KINDS/GROUPS 一致性；
- 新增 `tests/test_listeners_unit.py`：read_hello v2/v3/v4（117 字节）解析回显、坏魔数与未知版本拒绝、
  `_b32/_unb32` 多长度往返；
- 新增 `tests/test_cli_commands_unit.py`：`_mask_secret`、`_human`、`delivery_kinds`、`cli.main --help`
  全量 argparse 构建路径、旧导入符号保持；
- 新增 `tests/test_implant_units.py`：agent 门面导出、cfg_int/HELP_TEXT、identity 主机指纹与单实例辅助、
  ops build_id 标签 / persist_missing / persist_alive、Executor `pwd`/`help`/未知命令路径。
- 本地覆盖率实测（Windows · standard 后端）：**46.4%**（9796 statements / 5253 missed，较 1.0.4 的 35.5%
  提升约 11 个百分点）；CI 覆盖率门禁 `--fail-under` 由 **33 → 40**。

### mypy 扩面（3 → 10 个模块）
- `[tool.mypy].files` 纳入核心协议与 API 模块：`yitian/common/protocol.py`、`protocol_v4.py`、
  `protocol_gen.py`、`codec.py`、`server/errors.py`、`server/logs.py`、`server/api/console_assets.py`、
  `router.py`、`httpd.py`、`access.py`；修复 4 处类型问题（protocol.py 三处 `Optional[bytes]` 默认值、
  logs.py `_SECRETS: set` 注解）；本地与 CI `python -m mypy` 均 `Success: no issues found in 10 source files`。

### 长稳（P2-5）
- 已触发 `soak.yml` 的 2 小时完整运行（workflow_dispatch，ref=main，duration=7200），
  run id `51932179032`；完成后在 Actions → Soak → 该 run 的 artifact `bench-soak` 下载/归档
  `bench_soak.json`（本地 120s 基线仍为 `docs/tests/bench/results/1.0.8_120s.json`）。

### Java 协议向量
- 确认 CI `python 3.12` job 的 `tests/helpers/runall.py` 中 `test_protocol_vectors`（javac 编译 +
  java 运行 VecCheck，对拍 sid/sid3/psk/frame 黄金向量与长度/版本常量）与 `test_protocol_v4`
  （CryptoV4 P-256 ECDH + AES-GCM 对拍）均 PASS；本地同样通过。

## 1.0.9

「口径对齐与发布规范收口」批（第一批，洁净基线）。

- **文档版本口径统一至 1.0.9**：README（版本/CHANGELOG 行/ADR 行/质量与治理标题）、
  SECURITY（支持版本表 `1.0.x（当前 1.0.9）`）、`docs/manual.md`（新增当前版本口径行；
  历史 1.0.5 与 1.0.8 实测留档保留）、ADR 0001（清除「待签字 / Proposed / 评审稿」残留，
  D1–D3 全部标记已采纳）、`README.md`、`docs/manual.md` 与 `docs/manual.md（单文件）` 11 章。
- **`docs/manual.md`（1,623 行）拆分**：拆为 `docs/manual.md（单文件）01-quickstart.md` … `11-env.md`
  共 11 章，`docs/manual.md` 变为 25 行目录（含阅读顺序）；章内相对链接已按新深度修正。
- **`tools/quality_gate.py` 新增版本/口径一致性校验**：读取 `yitian/__init__.py` 的版本，
  校验 README `**版本 X**`、CHANGELOG 首个版本段、SECURITY `当前 X`、benchmarks
  `当前版本：X`、ADR 状态 Accepted 且无「待签字/Proposed/评审稿」残留；
  `--report`/`--update-baseline` 同样执行；不一致直接使门禁失败。
- **分支保护核实闭环**：新增 `tools/check_branch_protection.py`（读 `.env` 的 GitHub token，
  调 API 校验 main 分支保护：5 个必需检查、≥1 approving review、禁止 force push/删除、
  `enforce_admins=false` 与文档一致），实测通过并写入发布检查单。
- **Release 自动打包与 SHA256SUMS**：新增 `.github/workflows/release.yml`（tag push `v*`
  或 workflow_dispatch 指定 tag）：`git archive` 生成 `yitian-c2-<tag>.tar.gz`、计算
  `SHA256SUMS`、自动创建/更新 GitHub Release 并上传两个附件；`CONTRIBUTING.md` 同步。

## 1.0.8

### P2-4 收尾：listeners 包拆分 + console 静态资源外链
- `listeners.py` 1092 行 → `yitian/server/listeners/` 包：`common.py`(49，协议帧读取/公共导入)、
  `tcp.py`(284)、`http.py`(313)、`dns.py`(337)、`relay.py`(129)、`__init__.py`(8，完全兼容旧导入)；
  `TcpListener/HttpListener/DnsListener/RelayPipe/read_hello/_unb32` 等旧符号保持可导入。
- `console.html` 202KB → 外壳 HTML 32KB + `console.css` 44KB + `console.js` 124KB（同源外链，
  CSP 仍 `'self'`、无 CDN）；新增 `yitian/server/api/console_assets.py` 统一下发
  `/console`、`/console.css`、`/console.js`；`operator.py` 的 `_console` 改为委托、dispatch 允许三路径；
  `tests/test_sizes.py` 合并校验 HTML+JS 的体积占位符门禁。
- `tools/_tri_check.py` 文件清单同步 listeners 包、console 资源与 console_assets。

### P2-6：mypy 增量类型检查
- `requirements-dev` 锁入 `mypy==2.5.0`（含 mypy-extensions/pathspec/librt，均兼容 Python 3.10）；
  `pyproject.toml` 新增 `[tool.mypy]`（`follow_imports="skip"`、`ignore_missing_imports=true`），
  首批纳入 `yitian/server/errors.py`、`yitian/server/api/console_assets.py`、
  `yitian/common/protocol_v4.py` 三个关键小模块；CI quality gates 增加 `python -m mypy`。
- 后续新增/修改模块可逐步加入 `[tool.mypy].files` 扩面。

### P2-5 长稳基线
- 新增 `.github/workflows/soak.yml`：手动触发（默认 7200s，可填 86400）或每周计划跑真实 2h
  回环长稳并上传 `bench_soak.json`。
- 本地实测 120 秒长稳基线存于 `docs/tests/bench/results/1.0.8_120s.json`（API/任务延迟分位、RSS、句柄、
  错误计数）。

## 1.0.7

「巨石拆分 + 数字后缀清理」批：不改协议/线格式/API 行为，全部由测试与真编译验证。

### P1-1 YjAgent.cs 拆分（4503 → 11 个文件，最大 633 行）
- 原 `YjAgent.cs` 拆为：`YjTransport.cs`（352）、`YjUtil.cs`（291）、`YjExecutorCore.cs`（606）、
  `YjExecutorPersist.cs`（633）、`YjExecutorUsb.cs`（361）、`YjExecutorExt.cs`（231）、
  `YjExecutorNuke.cs`（504）、`YjExecutorAuto.cs`（503）、`YjAgent.cs`（Agent 主体，~445）、
  `YjAgentIo.cs`（420）、`YjProgram.cs`（368）；Executor/Agent 改 `partial class`，
  `cs_builder.py` 编译清单同步；csc.exe 真编译 + 加壳构建 + API E2E 通过。

### P1-2 implant 拆分
- `agent.py` 1873 → 269 行门面，拆出 `transports.py`（368）、`executor.py`（588）、`identity.py`（192）、
  `agent_core.py`（519）；`main`/旧导入符号全部保留。
- `ops.py` 1783 → 335 行门面（共享状态/辅助/`persist` 入口），拆出 `ops_win.py`（488）、
  `ops_lifecycle.py`（422）、`ops_linux.py`（162）、`ops_hide.py`（250）、`ops_spread.py`（186）。
- `linux_builder.py` / `tests/helpers/mkpayload.py` 打包清单、`tools/_tri_check.py` 同步新增模块；
  E2E/DNS/HTTP/P2P 测试通过。

### P1-3 数字后缀清理
- `YjEvasion2/3/4/5.cs` → `YjEvasionDeep/Cred/Forensics/Memory.cs`，类名 `EvasionDeep/Cred/Forensics/Memory`；
  `YjPersist2.cs` → `YjPersistEvent.cs`（`PersistEvent`）；`YjStrings3/4/5.cs` →
  `YjStringsCred/Forensics/Memory.cs`（同名类）；全部引用、cs_builder 清单、注释同步，无旧后缀残留。

### P2-4 其余模块拆分
- `delivery.py` 1254 → `delivery/` 包：`__init__.py`（160）、`common.py`（241）、`iso.py`（254）、
  `docs.py`（227）、`scripts.py`（395）；原 `delivery.KINDS/GROUPS/deliver/build_iso` 不变，iso/hta 生成实测通过。
- `cli.py` 1065 → `cli_common.py`（76：ApiClient/_mask_secret）、`cli_commands.py`（626：全部子命令）、
  `cli.py`（373：cmd_serve + main），打破 `python -m` 下的循环导入；config 校验/hardening_102 复测通过。
- `tools/quality_baseline.json` 随拆分路径重定键（33 个超复杂函数 / 9 个大文件，均为原存量搬运，无新增复杂度）。

### 仍未完成（如实留账）
- `listeners.py`（1092 行）与 `console.html`（约 200KB 内联资源）尚未拆分；
- P2-5 真实 2h/24h 长稳运行与 JSON 留档（框架/冒烟已用）；
- mypy 增量类型检查。

## 1.0.6

「P0-1 标准密码套件 v4 + 余项收口」：三端（Python 服务端/植入体、C#、Java）落地
协议 v4（suite 0x02 = P-256 ECDH + HKDF-SHA256 + AES-256-GCM），旧 v2/v3 保留可用；
另含能力包源码拆分、质量门禁、基准/长稳框架与一处真实缺陷修复。

### P0-1 协议 v4（ADR 0001 D1–D3 已采纳并落地）

- **线格式**：HELLO v4 = MAGIC(2)‖0x04‖0x02‖c_eph_pub P-256 未压缩点(65)‖c_nonce(16)‖
  build_id(16)‖host_uid(16) = 117 字节；ACK v4 = MAGIC‖0x04‖0x02‖s_eph_pub(65)‖
  s_nonce(16)‖proof(32) = 117 字节。transcript 绑定版本+套件；proof=HMAC-SHA256(psk,transcript)；
  psk 派生保持 `yitian-psk-v1` 不变（旧 build 注册/PSK 逻辑不变）。
- **密钥**：e1=ECDH(c_eph,s_eph)、e2=ECDH(c_eph,s_static_p256)（服务端对称计算）；
  IKM=e1‖e2‖psk；salt=SHA256(c_nonce‖s_nonce)；HKDF-SHA256(info=`yitian-v4-session`,72B)
  →k1(32)‖k2(32)‖iv1(4)‖iv2(4)；服务端 tx=k2/iv2、rx=k1/iv1，客户端相反。
- **AEAD**：AES-256-GCM；nonce=iv(4)‖seq(8 大端)；AAD=MAGIC‖方向('C'/'S')‖0x04‖0x02；
  密文 ct‖tag(16)；seq/重放/窗口语义与旧通道一致。
- **服务端**：首次启动生成并持久化 `server_p256.key`（32 字节标量，600）；`TeamServer.server_p256_pub/priv`；
  `core.accept_hello` 对 v4 签发 117 字节 ACK；`listeners.read_hello`/HTTP 握手、`Handshake.*` 支持按版本长度；
  旧 v2/v3 继续可用。
- **Python 植入体**：新增 `yitian/common/protocol_v4.py`（cryptography 的 P-256/ECDH/AESGCM，
  懒加载）；agent.py 握手按配置 `server_p256_pub` 走 v4；三个 builder + mkpayload 注入
  `server_p256_pub` 并打包新模块。
- **C# 植入体**：新增 `YjCryptoV4.cs`（P/Invoke bcrypt.dll：BCrypt ECDH P-256 + CNG AES-GCM，
  CNG RAW_SECRET 小端输出已翻转对齐；保持 .NET Framework 4.0/C# 5 与 csc.exe 可编）；
  `YjProto.cs` 增 v4 常量/ClientHelloV4/ClientFinishV4/V4SecureChannel；`YjAgent.cs` 握手与 ACK 长度
  适配；`cs_builder.py` 注入 `ServerP256PubB64` 并加入编译清单。
- **Java/Android**：新增 `CryptoV4.java`（JCA：EC secp256r1 KeyAgreement + AES/GCM/NoPadding +
  GCMParameterSpec）；`Proto.java` 的 Channel 支持双套件、新增 v4 握手/派生/ACK 长度；
  TcpTransport/HttpTransport 优先 v4；android_builder 注入 `SERVER_P256_PUB_HEX`。
- **测试**：新增 `tests/test_protocol_v4.py`（Python 原语 KAT/握手/通道篡改+重放/Python 载荷 v4 TCP E2E；
  Java 与 C# 的 P-256 ECDH + AES-GCM 跨语言对拍均通过）；实测 C# 载荷本地 E2E 通道为
  `V4SecureChannel version=4 suite=2` 并成功执行命令；协议 SSOT/向量/CS 构建/API E2E 全部通过。
- **SSOT**：`spec/protocol.json` 新增 v4 常量；`gen_protocol.py` 生成三端常量（`--check` 通过）。

### 其他收口

- **能力包源码拆分（P2-4 之一）**：`plugins.py` 由 850 行降至约 113 行，7 个包源码字符串移入
  `yitian/server/pack_defs/{net,cred,av,ui,spread,reg,collect}.py`（每个 <300 行），
  `plugins.py` 经 `pack_defs/__init__.py` 导入；`_PACKS/listing/packed/unpack_to_source` 行为不变。
- **P2-5 基准/长稳框架**：新增 `tools/bench.py`（临时目录起本地回环 team server + API + 真实 Python
  会话载荷；测 API 延迟分位、任务 round-trip、RSS、句柄/FD、错误计数；`--duration 7200/86400`
  即 2h/24h 运行，`--out` 落 JSON）、`tests/bench/soak_smoke.py`（3 秒冒烟，已接入 quality gates）
  与 `docs/manual.md`。开发机 3 秒冒烟：API p50≈14ms、任务 p50≈78ms、28 任务零错误。
- **P2-6 外部静态门禁**：新增 `pyproject.toml`；`requirements-dev` 锁入 ruff 0.17.8 / bandit 1.9.4
  （stevedore 固定 5.8.0 以兼容 Python 3.10）；CI quality gates 增加 `ruff check`（E9/F63//F82）、
  `bandit -ll`（中高危 + 逐条有据 skips）、bench 冒烟。
- **真实缺陷修复**：ruff F821 发现 `listeners.py` HTTP 会话名冲突兜底引用了未导入的
  `session_id_for_ip`，已补齐模块导入（此前只在同名冲突时 NameError）。

### 测试 / 版本

- 测试套件 27 → **28**（+`test_protocol_v4`）；版本 **1.0.6**；三端上报 `1.0.6-cs / -py / -java`。
- 旧 v2/v3 载荷在 1.0.6 服务端仍可用（双栈）；新生成载荷默认 v4。

## 1.0.5

「筑基收口」批（对应《yitian-c2 整体检查：还缺啥》第一批 + 新发现）：依赖锁与
CI 统一、治理基线与分支保护、CORS/请求体上限残余收口、质量棘轮门禁、测试
目录整理、README 拆分与二进制演示稿出库。协议线格式、API 语义与载荷大小不变；
1.0.0+ 载荷继续可用。**未编码 P0-1**（ADR 仍为 Proposed，待签字）。

### 安全边界收口（P0-2 / P0-3 残余）

- **CORS 默认收紧**：`cors_origins` 默认空 → 不下发任何 `Access-Control-Allow-*`，
  仅同源/同站；外部图形化分控需在 `server.json` 配逗号分隔 Origin 白名单（或显式
  `"*"`，仅本地开发）。带 Origin 的响应加 `Vary: Origin`；`docs/api-v2.md` 与
  `/api/v2` 自述同步更新。`config.validate_config` 校验 `cors_origins` 形态。
- **管理面请求体上限**：`_MAX_BODY` 从硬编码 140MB 改为配置 `max_body_mb`（默认
  **32MB**，1~256 可调）；超限立即 413 `ERR_BODY_TOO_LARGE` + `trace_id`，不读 body。
- 新增 `tests/test_cors_body_limits.py`：默认拒绝跨域、白名单回显、显式 `*`、
  413 立即拒绝（原始 socket 只发 headers）、限额内小请求正常、配置校验拒非法值。

### 依赖锁定与 CI 统一（P2-1 + 新发现 #1）

- 新增 `requirements.in`（运行期可选：pillow<13 / cryptography / paramiko / pycparser<3.12）
  与 `requirements-dev.in`（+ coverage<7.17），生成带哈希的 `requirements.lock` 与
  `requirements-dev.lock`；上界保证锁定版本同时支持 Python 3.10 与 3.12。
- `requirements.txt` 改为指向 `requirements.lock` 的兼容入口；新增 `tools/lock_deps.py`
  （生成 / `--check`）。CI 全部改为
  `python -m pip install --require-hashes -r requirements-dev.lock`，不再硬编码包清单；
  移除已不需要的 python-pptx 与未使用的 pytest。
- 锁版本：pillow 12.3.0 / cryptography 51.0.1 / paramiko 5.1.0 / bcrypt 5.1.0 /
  cffi 2.1.1 / pycparser 3.11 / pynacl 1.6.2 / invoke 3.0.3 / coverage 7.16.2。

### 质量棘轮门禁（P2-6 起步）

- 新增 `tools/quality_gate.py` + `tools/quality_baseline.json`（纯标准库）：
  - 函数 McCabe 复杂度 ≤20；超过的 33 个存量函数冻结在基线，禁止新增或增长；
  - 单文件 ≤500 行；超过的 11 个存量文件冻结行数，禁止继续变大；
  - `--report` 查看热点，`--update-baseline` 仅维护者显式刷新（可审计）。
- 新增 `tests/test_quality_gate.py`；CI 新增 `quality gates` job（lock/secret/
  quality_gate/SSOT/compileall）。
- CI 覆盖率门禁从 `--fail-under=30` 提升到 **33**（1.0.4 实测 CI 34.2%）。

### 治理与文档（P2-2 / P2-3 + 新发现 #3/#4/#6）

- 新增 `SECURITY.md`、`CONTRIBUTING.md`、`CONTRIBUTING.md`、`README.md`、
  `.github/CODEOWNERS`、PR 模板与 Issue 模板（bug/feature）。
- **README 拆分**：原 1596 行 → `README.md`（约 130 行门面 + 导航 + 快速开始 +
  载荷形态表 + 质量治理摘要）+ `docs/manual.md`（完整手册，保留全部章节）；
  `tests/test_sizes.py` 仍解析 README 体积表并已移除 PPT 检查。
- 二进制演示稿 `docs/倚天剑-产品介绍.pptx` 上传到 v1.0.4 Release 附件
  （`yitian-product-intro.pptx`）并从仓库删除；README 链接指向附件。
- `tests/` 下划线文件归位：`_mkpayload.py` → `tests/helpers/mkpayload.py`、
  `_runall.py` → `tests/helpers/runall.py`、`_reside_check.cs` →
  `tests/helpers/reside_check.cs`；5 个测试的 import 与 CI/文档命令同步更新。
- 分支保护补强：必需检查 5 个（python 3.10 / 3.12 / pure fallback / quality gates /
  windows csc payload build）+ 至少 1 个 approving review，`strict=false`，
  禁止 force push/删除，admin 可绕过（`enforce_admins=false`）。

### 测试 / 版本

- 测试套件 25 → **27**（+`test_cors_body_limits`、`test_quality_gate`）。
- 版本 1.0.5；三端载荷上报 `1.0.5-cs / -py / -java`；参考体积不变
  （157184 / 361472 / 81575 字节）。

### 仍未做（下一批 1.0.6，见《整体检查》第二批）

- P0-1 三端标准密码编码（ADR 仍 Proposed，待业主对 D1 .NET4.0+CNG / D2 P-256+AES-GCM /
  D3 v4 字段与过渡窗口签字）；
- P1-3 数字后缀清理、P1-1 `YjAgent.cs` 拆分、P1-2 `implant` 拆分；
- P2-4 次级模块拆分（`cli` / `listeners` / `plugins` / `delivery` / `console.html`）、
  P2-5 长稳压测基线。
- P2-6 的 ruff / mypy / bandit 外部 linter 基线：本版先以纯标准库棘轮（复杂度/大文件）落地，
  外部 linter 的存量 baseline 与 CI job 留待后续（避免一次性引入未验证规则把 CI 卡死）。

## 1.0.4

「筑基与收口」批：**P0-4 工具分类治理**、**P1-6 CI 门禁与残余验证补齐**、
**P1-5 结构化日志 / 审计日志 / 错误码与 trace_id**，以及 **P0-1 三端密码学
决策评审稿（仅文档）**。不拆大文件、不改协议线格式、不改 API 语义；1.0.0+ 载荷
继续可用。

### P0-4 · tools/ 三分类（不含历史凭据清理）

- 按引用关系与职责分类，写入 `CONTRIBUTING.md`：
  - **A 类保留**：`_env.py`、`_tri_check.py`、`_tri_console.py`、`_publish_audit.py`、
    `build_cs.py`、`deploy_srv.py`、`verify_deploy.py`、`install_refs.py`、
    `audit.py`、`xaudit.py`、`chk.py`、`codegen/gen_protocol.py`、新增 `secret_scan.py`；
    不按「下划线 = 临时」一刀切。
  - **B 类移入 `tools/local/` 并加入 `.gitignore`**（17 个个人工作流/一次性排查
    脚本：`_gh_*`、`_push.py`、`_ui_check.py`、`_ui_shot.py`、`_check_console.py`、
    `_stat.py`、`_smoke.py`、`_lint.py`、`_cs_check.py`、`_evt_verify.py`、
    `persist_demo.py`、`_local_scan.py`）；移动时修正 `__file__` 路径推导，本机仍可用。
  - **C 类删除**：无。
- 新增 `tools/secret_scan.py`：`--tracked`（CI）/ `--staged`（pre-commit）扫描
  明显凭据形态（GitHub PAT、AK、私钥块、`YJ_*` 非空赋值）、本地 `YJ_BAD_WORDS`
  与误跟踪临时路径；只输出「文件 + 规则名」，不回显明文，不回溯历史。
- 新增 `.pre-commit-config.yaml`（可选 `pre-commit install`）。
- `tests/test_multi_session.py` 里原开发机主机名夹具改为 `HOST-A` / `HOST-B`。
- 未做：`git filter-repo`、历史密钥扫描整改（按业主指示排除）。

### P1-5 · 结构化日志 / 审计 / 错误码

- 新增 `yitian/server/logs.py`：
  - `server.jsonl`（JSON Lines，5MB×3 轮转，权限 600）：`ts/level/logger/event_type/
    message/trace_id/session_id/duration_ms` + 扩展字段（`http.access` 含 method/path/
    status/source_ip；`conn.rejected` 含 component/cap；`http.error`）；
  - `audit.log`（独立轮转）：`ts/actor/source_ip/action/target/result/trace_id/detail`，
    覆盖登录成功/失败、任务下发、构建、文件 pull/push/grab/upload/share、intel collect、
    deliver、pivot 配置、会话/产物/诱饵删除、`/dl/<ticket>` 下载；
  - 全局脱敏：`mask_text`（token/password/secret/authorization/cookie 键值、
    `Bearer ...`、GitHub PAT、私钥块）+ `register_secret` 登记的字面量密钥
    （API token / 口令 / SOCKS 密码），在 Formatter 输出前统一处理；
  - 开关：`log_dir` / `log_stdout` 配置项或 `YJ_LOG_STDOUT=1`；未初始化时
    NullHandler 不落盘（单元测试友好）。
- 新增 `yitian/server/errors.py`：稳定 `ErrorCode` 与 `classify_error(status, msg)`。
- API 错误响应保留 `error` 字段，并新增 `error_code`、`trace_id`，响应头加
  `X-Trace-Id`；`/api/login 401` → `ERR_AUTH_INVALID`、未授权 → `ERR_AUTH_REQUIRED`、
  429 登录锁定 → `ERR_AUTH_LOCKED`、路径越界 → `ERR_PATH_FORBIDDEN` 等。
- HTTP 访问 / 审计包装拆为 `yitian/server/api/access.py`（`AccessLogMixin`），
  `operator.py` 保留原 `_dispatch`；`cli.cmd_serve` 启动时 `configure_logging()`
  并登记密钥；`httpd.py` / `listeners.py` 并发拒绝写 `conn.rejected` 结构化告警。
- 启动期 `print` 日志格式保持不变（`加密后端` 等验收关键词不受影响）。
- 新增 `tests/test_logging_audit.py`。

### P1-6 · CI 门禁与残余验证

- 新增 5 个测试套件（20 → 25）：
  - `test_api_boundaries.py`：api 包模块行数（告警 500 / 硬上限 650）、无循环导入、
    Mixin 组合与旧导入符号；
  - `test_route_matrix.py`：44 条路由 × 未授权 401 + 错误码/trace_id + 安全头矩阵；
  - `test_semaphore_bounds.py`：`BoundedSemaphore(2)` 打满即拒绝、不新增线程、
    处理完成后槽位归还、归还后可继续服务；
  - `test_protocol_vectors.py`：Java（javac/java）与 C#（Windows csc.exe）真实
    编译运行，消费 `spec/test_vectors.json` 核对 sid/sid3/psk/frame/长度常量；
  - `test_logging_audit.py`：见 P1-5。
- `.coveragerc` + CI 覆盖率基线：本地标准后端实测 **35.5%**（9310 statements /
  6008 missed，含 implant），初始门禁 `--fail-under=30`，上传 `coverage.xml` 留档；
  后续只升不降。
- CI 变更：Ubuntu 3.10（standard）与 3.12（standard + coverage）矩阵、新增
  `python 3.12 pure crypto fallback` job（`YJ_CRYPTO_BACKEND=pure` 全量套件）、
  Windows job 增加 `secret_scan`、SSOT check、`test_protocol_vectors`；
  所有 job 增加 `secret_scan --tracked` 与 SSOT 校验。

### P0-1 · ADR 0001 决策评审稿（仅文档）

- `docs/architecture.md` 增补 1.0.4 决策评审稿（状态 Proposed，待业主签字）：
  - D1：推荐保持 `.NET Framework 4.0`，新套件走 Windows CNG `BCrypt` P/Invoke
    （备选 .NET 8 单文件，代价是体积/运行时依赖）；
  - D2：标准套件 `0x02` 推荐 ECDH P-256 + HKDF-SHA256 + AES-256-GCM
    （Android API 21+/Windows CNG/Python cryptography 三端平台库原生覆盖）；
  - D3：协议 v4 字段清单与 legacy 过渡窗口（1.0.x 保留 v2/v3，1.1.x 可关，
    2.0.0 删除手写原语）。本批不改任何密码代码与线上字节。

### 文档 / 版本

- 版本 1.0.4；README 更新结构（`logs.py` / `errors.py` / `api/access.py`）、
  7.9 日志与错误码、测试套件 25、CI/覆盖率门禁说明；
- `CONTRIBUTING.md` 新增（tools/ 三分类清单）。

### 仍顺延

- P0-1 编码（阻塞于 ADR 签字）；P1-1 `YjAgent.cs` 拆分、P1-2 Linux 轨拆分、
  P1-3 数字后缀盘点清理；全部 P2。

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

### 未完成（后续版本）

- P0-1 三端统一标准原语（Python 侧可选标准后端已完成；C#/Java 需协议套件协商与
  C# 目标框架决策）；P0-4 工具目录整理；P1-1 / P1-2 / P1-3 / P1-5 / P1-6 及全部 P2。

## 1.0.2

任务书 P0 第一批落地 + 文档/数据口径对齐。协议线格式未变（v2/v3 继续可混跑），
1.0.0 / 1.0.1 载荷无需重新生成。密码学取舍见 `docs/architecture.md`。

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
