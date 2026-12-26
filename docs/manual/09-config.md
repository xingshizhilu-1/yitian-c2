> 所属：[完整使用手册](../manual.md) · 章节：附录 A · 配置文件全项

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

