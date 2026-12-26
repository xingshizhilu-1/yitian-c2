> 所属：[完整使用手册](../manual.md) · 章节：故障排查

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

