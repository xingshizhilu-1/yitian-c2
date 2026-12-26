# 参与贡献

## 环境

- Python **3.10+**（服务端核心仅用标准库；开发/测试依赖见锁文件）
- Windows 上构建/测试 C# 载荷需要系统自带 `csc.exe`（.NET Framework 4.0+）
- Linux 构建 C# 载荷需要 Mono + `python tools/install_refs.py`（可选）
- 构建 Android APK 需要 JDK 11+ 与 Android SDK（可选）
- JS 静态检查需要 Node.js（`node --check`）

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
python tests\helpers\runall.py                 # 35 个脚本式测试套件（不是 pytest）
python tools\codegen\gen_protocol.py --check   # 协议 SSOT 同步
python tools\secret_scan.py --tracked          # 敏感串/临时路径门禁
python tools\quality_gate.py                   # 圈复杂度/大文件棘轮 + 版本口径
python tools\arch_check.py                     # 分层依赖方向 + 模块级循环
python tools\js_lint.py                        # 控制台 JS 语法 + 资源表/HTML 引用一致
python -m ruff check yitian tests tools --exclude tools/local   # 语法/未定义名级静态检查
python -m bandit -q -r yitian -ll -c pyproject.toml             # SAST（中高危，跳过项见配置）
python -m mypy                                 # 增量类型（files 见 pyproject.toml）
python tests\bench\soak_smoke.py               # 3 秒回环基准冒烟
python -m compileall -q yitian tools tests
```

双加密后端（CI 同样执行）：

```powershell
$env:YJ_CRYPTO_BACKEND="pure";     python tests\helpers\runall.py
$env:YJ_CRYPTO_BACKEND="standard"; python tests\helpers\runall.py
```

可选的提交前门禁：`pip install pre-commit && pre-commit install`（只查暂存区）。

## 代码规范

- 服务端与植入体核心保持**纯标准库**；新增第三方依赖必须同步 `requirements*.in`
  与锁文件，并说明为何不能只用标准库。
- 协议常量只在 [spec/protocol.json](spec/protocol.json) 修改，然后运行
  `python tools/codegen/gen_protocol.py`；**不要手改** `protocol_gen.py`、
  `YjProtoGen.cs`、`ProtoGen.java`、`spec/test_vectors.json`。
- 依赖方向遵守 [docs/architecture.md](docs/architecture.md)：只允许 L4→L3→L2→L1；
  `tools/arch_check.py` 失败时改代码结构，不要绕过规则。
- 新增/修改的公开函数写清用途与边界条件；错误响应保持
  `{"error": ..., "error_code": ..., "trace_id": ...}` 兼容约定。
- 不要在同一个 PR 里混合「纯搬运拆分」与「行为变更」。
- 不提交凭据、`.env`、keystore、数据库、`_run*`/`_tmp_*` 产物。

## tools/ 目录约定

正式工具都留在 `tools/`，按用途分组：

| 分组 | 脚本 |
|---|---|
| 运维/发布 | `deploy_srv.py`、`verify_deploy.py`、`_tri_check.py`、`_tri_console.py`、`check_branch_protection.py`、`install_refs.py`、`_env.py`（内部库） |
| 质量门禁 | `secret_scan.py`、`_publish_audit.py`、`quality_gate.py`、`arch_check.py`、`js_lint.py`、`lock_deps.py`、`audit.py`、`xaudit.py` |
| 构建/生成 | `build_cs.py`、`codegen/gen_protocol.py` |
| 基准 | `bench.py`（长稳/延迟），配合 `tests/bench/soak_smoke.py` |
| 其它 | `chk.py`（旧内联 JS 检查，现由 `js_lint.py` 取代） |

- 不按「下划线前缀」判断临时脚本；个人调试/一次性脚本放 `tools/local/`（已忽略）。
- 新增正式工具请在本节登记用途，并接入对应测试或 CI 步骤。

## PR 要求

- 通过全部必需 CI 检查：`python 3.10`、`python 3.12`、`python 3.12 pure crypto fallback`、
  `windows csc payload build`、`quality gates`。
- 有实质变更时更新 [CHANGELOG.md](CHANGELOG.md)（新建 `## x.y.z` 或 `## 未发布` 段）。
- 文档改动只更新已有文件（README / 本文件 / `docs/manual.md` / `docs/api-v2.md` /
  `docs/architecture.md`），**不新增零散文档**。
- 涉及安全边界（鉴权、CORS、请求体、日志脱敏、协议）时在 PR 描述中写明影响与测试证据。

## 发布流程

版本号规则（十进制进位，单段 0–9）：每次发布只把 PATCH 位 +1，满 10 向中间位进一位
（1.0.9 → 1.1.0、1.1.9 → 1.2.0）；不跳号，也不写出 1.0.10、1.0.99999 这类末位多位数。
**没有实质变更时不升版本**，只改项目。

### 发布前

- [ ] `main` 工作区干净且与 `origin/main` 对齐（网络受限时走本地代理
      `-c http.proxy=http://127.0.0.1:7897`）。
- [ ] 全部测试通过：`python tests\helpers\runall.py`（standard 与 pure 各一遍）。
- [ ] `gen_protocol.py --check`、`secret_scan.py --tracked`、`quality_gate.py`、
      `arch_check.py`、`lock_deps.py --check` 通过。
- [ ] GitHub Actions 五个必需 job 全绿。
- [ ] `CHANGELOG.md` 新版本段完整（修复/新增/安全/未完成）。
- [ ] `yitian/__init__.py` 版本号已提升；协议/API 兼容性影响已确认。
- [ ] `README.md` / `docs/` 与实际行为一致、无死链；版本口径一致。

### 发布

- [ ] 提交 `release: x.y.z ...` 并 push 到 `main`。
- [ ] `git tag -a vX.Y.Z -m "..."` 并 push tag。
- [ ] 确认 `release` workflow 生成并上传 `yitian-c2-vX.Y.Z.tar.gz` 与 `SHA256SUMS`
      （tag push 自动触发；也可 `workflow_dispatch` 指定 tag 补传）。
- [ ] `gh release download vX.Y.Z` 后 `sha256sum -c SHA256SUMS` 验证附件。

### 部署（仅当 `yitian/` 代码变化）

- [ ] `python tools\_tri_check.py`（本地 / GitHub / 服务器一致）。
- [ ] `python tools\deploy_srv.py` 部署；确认服务 active、`加密后端`、`结构化日志` 行正常。
- [ ] 线上抽检：`/api/v2/state`、`/console` 安全头、`/root/.yitian/logs/*` 权限 600
      且无明文 token / 口令。
- [ ] 受控端到端：临时载荷（关闭持久化/隐藏）上线 → `sysinfo` → `shell` → 清理。

### 发布后

- [ ] 检查 GitHub Release 附件（演示稿/校验和）。
- [ ] 若涉及安全修复：发布 Security Advisory 并在 CHANGELOG 标注。
- [ ] 运行 `python tools/check_branch_protection.py`，确认输出 `branch protection OK`
      （5 个必需检查、≥1 审核、禁止 force push/删除）。
