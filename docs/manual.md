# 倚天剑 · 完整使用手册

> 原单文件手册（1,623 行）已按章节拆分到 `docs/manual/`，本页为目录。<br>当前版本：**1.1.0** · [返回 README](../README.md) · [文档索引](INDEX.md)

| 章节 | 内容 |
|---|---|
| [01-quickstart](manual/01-quickstart.md) | 五分钟跑起来（环境、启动、首个载荷上线） |
| [02-console](manual/02-console.md) | 控制台界面（会话/终端/文件/任务/跳板/构建/投递） |
| [03-commands](manual/03-commands.md) | 命令参考（植入体命令、CLI、生成载荷、投递） |
| [04-advanced](manual/04-advanced.md) | 进阶用法（混传、P2P、能力包、休眠、横向、反取证、保活） |
| [05-deploy](manual/05-deploy.md) | 部署到服务器（一键部署、端口、访问控制、公网载荷、运维、自检） |
| [06-troubleshooting](manual/06-troubleshooting.md) | 故障排查 |
| [07-principles](manual/07-principles.md) | 原理（协议栈、sid、任务状态机、零依赖、结构、tools、v4、日志、安全边界） |
| [08-boundaries](manual/08-boundaries.md) | 边界与注意事项 |
| [09-config](manual/09-config.md) | 附录 A · 配置文件全项 |
| [10-tests](manual/10-tests.md) | 附录 B · 测试 |
| [11-env](manual/11-env.md) | 附录 C/D · 环境依赖与凭据环境变量 |

## 阅读顺序建议

- 首次上手：01 → 02 → 03
- 线上部署：05 → 06 → 07
- 二次开发/审计：07 → 08 → 09 → 10 → 11

> 文档口径：版本号以 `yitian/__init__.py` 为准；`tools/quality_gate.py` 会校验 README / CHANGELOG / SECURITY / ADR / benchmarks 的版本与状态一致性。
