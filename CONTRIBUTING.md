# 参与贡献

## 环境

- Python **3.10+**（服务端核心仅用标准库；开发/测试依赖见锁文件）
- Windows 上构建/测试 C# 载荷需要系统自带 `csc.exe`（.NET Framework 4.0+）
- Linux 构建 C# 载荷需要 Mono + `python tools/install_refs.py`（可选）
- 构建 Android APK 需要 JDK 11+ 与 Android SDK（可选）

```powershell
python -m pip install --require-hashes -r requirements-dev.lock
```

不要直接 `pip install` 未锁定的依赖。修改依赖后重新生成锁文件：

```powershell
python -m pip install pip-tools
python tools\lock_deps.py
python tools\lock_deps.py --check
```

## 本地检查（提交前必跑）

```powershell
python tests\helpers\runall.py                 # 全部测试套件（脚本式，不是 pytest）
python tools\codegen\gen_protocol.py --check   # 协议 SSOT 同步
python tools\secret_scan.py --tracked          # 敏感串/临时路径门禁
python tools\quality_gate.py                   # 圈复杂度/大文件棘轮门禁
python -m ruff check yitian tests tools --exclude tools/local   # 语法/未定义名级静态检查
python -m bandit -q -r yitian -ll -c pyproject.toml             # SAST（中高危，跳过项见配置）
python tests\bench\soak_smoke.py               # 3 秒回环基准冒烟
python -m compileall -q yitian tools tests
```

双加密后端（CI 同样执行）：

```powershell
$env:YJ_CRYPTO_BACKEND="pure";     python tests\helpers\runall.py
$env:YJ_CRYPTO_BACKEND="standard"; python tests\helpers\runall.py
```

可选的提交前门禁：

```powershell
pip install pre-commit
pre-commit install        # 使用 .pre-commit-config.yaml，只查暂存区
```

## 代码规范

- 服务端与植入体核心保持**纯标准库**；新增第三方依赖必须同步 `requirements*.in`
  与锁文件，并说明为何不能只用标准库。
- 协议常量只在 [spec/protocol.json](spec/protocol.json) 修改，然后运行
  `python tools/codegen/gen_protocol.py`；**不要手改** `protocol_gen.py`、
  `YjProtoGen.cs`、`ProtoGen.java`、`spec/test_vectors.json`。
- 不按「下划线前缀」判断临时脚本：正式工具留在 `tools/`（见
  [docs/tools-inventory.md](docs/tools-inventory.md)），个人调试脚本放
  `tools/local/`（已忽略）。
- 不提交凭据、`.env`、keystore、数据库、`_run*`/`_tmp_*` 产物。
- 新增/修改的公开函数写清用途与边界条件；错误响应保持
  `{"error": ..., "error_code": ..., "trace_id": ...}` 兼容约定。
- 不要在同一个 PR 里混合「纯搬运拆分」与「行为变更」。

## PR 要求

- 通过全部必需 CI 检查：`python 3.10`、`python 3.12`、
  `python 3.12 pure crypto fallback`、`windows csc payload build`、`quality gates`。
- 更新 [CHANGELOG.md](CHANGELOG.md) 的 Unreleased/新版本段落。
- 涉及文档改动时同步更新 [README.md](README.md) / `docs/` 相关页面。
- 涉及安全边界（鉴权、CORS、请求体、日志脱敏、协议）时在 PR 描述中写明影响与测试证据。

维护者合并前请确认 `main` 分支保护仍要求上述检查与至少 1 个批准（见
[RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)）。
