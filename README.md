# 倚天剑 · Yitian

**版本 1.1.2** · [完整使用手册](docs/manual.md) · [更新日志](CHANGELOG.md) · [文档索引](docs/INDEX.md) · [MIT](LICENSE)

自研 C2（Command & Control）框架：一套 team server + 多传输植入体 + Web 控制台。
服务端是**纯标准库 Python**（不装任何第三方包也能跑），植入体可编成 C# 原生 exe、
Linux 单文件 `.py` 或 Android APK。

> 仅用于授权的安全测试、研究与防御性评估；漏洞上报与使用边界见 [SECURITY.md](SECURITY.md)。

## 文档导航

| 文档 | 内容 |
|---|---|
| [docs/manual.md](docs/manual.md) | 完整手册目录（按章节拆分到 `docs/manual/`）：5 分钟跑起来、控制台/终端/跳板/构建/投递、命令参考、进阶用法、服务器部署、故障排查、原理、编码与配置、测试、环境依赖 |
| [docs/api-v2.md](docs/api-v2.md) | 外部图形化分控接入的 `/api/v2/*` REST/WS 接口 |
| [docs/architecture.md](docs/architecture.md) | 分层架构、模块地图、依赖规则（CI 自动门禁）、调用链与架构债务 |
| [docs/INDEX.md](docs/INDEX.md) | 全部文档与治理文件索引 |
| [CHANGELOG.md](CHANGELOG.md) | 版本变更记录（当前 1.1.2） |
| [docs/adr/0001-crypto-migration.md](docs/adr/0001-crypto-migration.md) | 密码学迁移决策（D1–D3 已采纳；1.0.6 三端 v4 落地） |
| [docs/tools-inventory.md](docs/tools-inventory.md) | `tools/` 三分类清单（正式工具 / 本地脚本 / 无删除项） |
| [SECURITY.md](SECURITY.md) | 漏洞报告渠道、响应时效与安全基线 |
| [CONTRIBUTING.md](CONTRIBUTING.md) · [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) | 贡献规范、本地检查与发布检查单 |
| [docs/倚天剑-产品介绍 · Release 附件](https://github.com/xingshizhilu-1/yitian-c2/releases/download/v1.0.4/yitian-product-intro.pptx) | 20 页产品介绍演示文稿（二进制不再入库） |

## 快速开始

```powershell
python --version          # 3.10+（核心运行时纯标准库）
python -m yitian.server.cli serve --socks 1080
```

浏览器打开 `http://127.0.0.1:5000/console`（本地默认监听 127.0.0.1:5000）。
在线生成的 token 会写进 `~/.yitian/server.json`；启动日志只打印脱敏值。
详细步骤、界面说明、载荷生成与投递、线上部署见 [docs/manual.md](docs/manual.md)。

### 载荷形态与参考体积

| 形态 | 参考体积（Windows `csc.exe` / CPython 3.12 参考构建） | 目标环境 |
|---|---|---|
| C# 原生 exe | 约 153 KB（裸 352 KB） | .NET Framework 4.0+（Win10/11 自带 `csc.exe` 可直接编译） |
| Linux 单文件 .py | 约 79 KB | 目标机自带 `python3`；`curl -fsSL <url> \| python3 -` 可跑 |
| Android APK | 约 36 KB（历史实测，未在 CI 重建） | Android 5.0+ |

> 体积是**参考值**：控制台与 `/api/env` 的 `sizes` 字段显示当前服务端最近一次真实
> 构建的字节数（Linux 服务器走 Mono/mcs 时通常差几 KB），以控制台实测为准。
> 版本号以 `yitian/__init__.py` 的 `__version__` 为唯一来源，三端载荷随构建期注入。

## 仓库结构（简）

```
yitian/
├── common/       协议 / 密码学（purecrypto 可选 cryptography 后端）/ codec / config / protocol_gen
├── server/       TeamServer、监听器、API 包（api/）、构建器、投递、日志、错误码、控制台
├── implant/      Linux/测试用 Python 植入体（agent.py / ops.py / post.py）
├── android/      Android Java 植入体源码
spec/             protocol.json（协议 SSOT）+ test_vectors.json
tests/            test_*.py 套件 + helpers/（runall.py / mkpayload.py / reside_check.cs）
tools/            正式运维与门禁脚本；codegen/、local/（个人脚本，忽略）
docs/             手册、API、ADR、工具清单
```

## 质量与治理（1.1.2）

- **测试**：`python tests/helpers/runall.py` 跑全部 33 个脚本式套件（`standard` 与 `pure`
  两种加密后端均验证）；Windows 上额外由 CI 真实 `csc.exe` 构建 C# 载荷并做
  C#/Java 黄金向量对拍。
- **CI**：GitHub Actions 4+1 个 job——`python 3.10`、`python 3.12`（含覆盖率）、
  `python 3.12 pure crypto fallback`、`quality gates`、`windows csc payload build`；
  main 分支保护要求这些状态检查 + 1 个 approving review，禁止 force push/删除。
- **依赖**：`requirements.in` / `requirements-dev.in` → 带哈希的
  `requirements.lock` / `requirements-dev.lock`（`python tools/lock_deps.py` 生成；
  CI 用 `pip install --require-hashes -r requirements-dev.lock`）。
- **门禁**：`tools/secret_scan.py`（敏感串/临时路径）、`tools/quality_gate.py`
  （圈复杂度 ≤20 与大文件 ≤500 行的棘轮基线 `tools/quality_baseline.json`）、
  `ruff`（语法/未定义名级规则）、`bandit`（中高危 SAST，跳过项见 `pyproject.toml`）、
  `tests/bench/soak_smoke.py`（3 秒回环基准）、`tools/codegen/gen_protocol.py --check`（协议 SSOT）。
- **协议 v4**：新生成载荷默认走标准套件 0x02（P-256 ECDH + HKDF-SHA256 + AES-256-GCM，HELLO/ACK 117 字节），三端已实现；旧 v2/v3 载荷继续可用（详见 [CHANGELOG](CHANGELOG.md) 1.0.6）。
- **安全边界**：CORS 默认仅同源（外部 GUI 需配 `cors_origins`）；管理面请求体默认
  32MB 上限（`max_body_mb`）；登录限速、Bearer 恒定时间比较、安全响应头与 CSP；
  运行期 JSON 日志 + 独立审计日志，敏感字段统一脱敏、文件 600。

## 开发

```powershell
python -m pip install --require-hashes -r requirements-dev.lock
python tests\helpers\runall.py
python tools\secret_scan.py --tracked
python tools\quality_gate.py
python tools\codegen\gen_protocol.py --check
```

贡献流程与 PR 要求见 [CONTRIBUTING.md](CONTRIBUTING.md)；发布见
[RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)；安全报告见 [SECURITY.md](SECURITY.md)。

## 许可

[MIT](LICENSE)
