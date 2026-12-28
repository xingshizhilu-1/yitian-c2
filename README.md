# 倚天剑 · Yitian

**版本 1.3.12** · [完整使用手册](docs/manual.md) · [架构](docs/architecture.md) · [更新日志](CHANGELOG.md) · [MIT](LICENSE)

自研 C2（Command & Control）框架：一套 team server + 多传输植入体 + Web 控制台。
服务端是**纯标准库 Python**（不装任何第三方包也能跑），植入体可编成 C# 原生 exe、
Linux 单文件 `.py` 或 Android APK。

> 仅用于授权的安全测试、研究与防御性评估；漏洞上报与使用边界见 [SECURITY.md](SECURITY.md)。

## 文档导航

| 文档 | 内容 |
|---|---|
| [docs/manual.md](docs/manual.md) | 完整使用手册：快速上手、控制台、命令参考、进阶、部署、排障、原理、边界、配置、测试、基准、环境依赖 |
| [docs/api-v2.md](docs/api-v2.md) | 外部图形化分控接入的 `/api/v2/*` REST/WS 接口 |
| [docs/architecture.md](docs/architecture.md) | 分层架构、模块地图、依赖规则（CI 门禁）、调用链、决策记录（ADR 0001/0002）与架构债务 |
| [CHANGELOG.md](CHANGELOG.md) | 版本变更记录（当前 1.3.12） |
| [CONTRIBUTING.md](CONTRIBUTING.md) | 环境、本地检查、代码规范、tools 约定、PR 要求、发布流程 |
| [SECURITY.md](SECURITY.md) | 漏洞报告渠道、响应时效与安全基线 |
| [产品介绍演示稿 · Release 附件](https://github.com/xingshizhilu-1/yitian-c2/releases/download/v1.0.4/yitian-product-intro.pptx) | 20 页 PPT（二进制不入库） |

## 快速开始

```powershell
python --version          # 3.10+（核心运行时纯标准库）
python -m yitian.server.cli serve --socks 1080
```

浏览器打开 `http://127.0.0.1:5000/console`（本地默认监听 127.0.0.1:5000）。
在线生成的 token 会写进 `~/.yitian/server.json`；启动日志只打印脱敏值。
详细步骤、界面说明、载荷生成与投递、线上部署见 [docs/manual.md](docs/manual.md)。

## 新增能力速览（1.3.x）

- **热更新 F1**：`POST /api/update`（OOB 下载或 `inband:true` 分块），C#/Python 已闭环；CLI `update`。
- **多端点/节律热配置 F2/F3/F9**：构建表单高级 JSON、CLI `gen --endpoints/--rhythm`；`GET/PATCH /api/sessions/<id>/config`、`POST .../wake`。
- **实时桌面 F8**：控制台「桌面」标签页，画面/鼠标/键盘/Unicode 文本。
- **自适应画像 F7**：`GET /api/sessions/<id>/profile`，CLI `profile`，构建表单可选 `adaptive`。
- **Mesh F6**：静态候选 + UDP 发现，`GET /api/topology`、`GET /api/sessions/<id>/relay_candidates`。
- **F11 现构建**：构建面板固定永久一行命令。
- 详细 API/用法见 [docs/manual.md](docs/manual.md) 与 [CHANGELOG.md](CHANGELOG.md)。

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

## 质量与治理（1.3.2）

- **测试**：`python tests/helpers/runall.py` 跑全部 48 个脚本式套件（`standard` 与 `pure`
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

贡献流程、发布流程见 [CONTRIBUTING.md](CONTRIBUTING.md)；安全报告见 [SECURITY.md](SECURITY.md)。

## 许可

[MIT](LICENSE)
