> 所属：[完整使用手册](../manual.md) · 章节：附录 B · 测试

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

33 个套件：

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

