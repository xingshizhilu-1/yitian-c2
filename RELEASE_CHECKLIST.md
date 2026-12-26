# 发布检查清单

版本号规则（十进制进位，单段 0–9）：每次发布只把 PATCH 位 +1，满 10 向中间位进一位（1.0.9 → 1.1.0、1.1.9 → 1.2.0）；
不跳号，也不写出 1.0.10、1.0.99999 这类末位多位数。1.0.0–1.0.5 为早期历史，1.0.6–1.0.9 为统一后的补丁号，之后按进位规则递增。

## 发布前

- [ ] `main` 工作区干净，且本地与 `origin/main` 对齐（网络受限时走本地代理
      `-c http.proxy=http://127.0.0.1:7897` 或 `tools/local/_gh_push.py`）。
- [ ] 全部测试套件通过：`python tests\helpers\runall.py`（standard 与 pure 各一遍）。
- [ ] `python tools\codegen\gen_protocol.py --check`、`python tools\secret_scan.py --tracked`、
      `python tools\quality_gate.py`、`python tools\lock_deps.py --check` 通过。
- [ ] GitHub Actions 全部必需 job 绿色（python 3.10 / 3.12 / pure fallback /
      windows csc build / quality gates）。
- [ ] `CHANGELOG.md` 新版本段落完整（修复/新增/安全/未完成）。
- [ ] `yitian/__init__.py` 版本号已提升；协议/API 兼容性影响已确认。
- [ ] `README.md` / `docs/` 与实际行为一致；无死链。

## 发布

- [ ] 提交 `release: x.y.z ...` 并 push 到 `main`。
- [ ] `git tag -a vX.Y.Z -m "..."` 并 push tag（网络受限用 GitHub API 创建 ref）。
- [ ] 创建 GitHub Release（正文取自 CHANGELOG 对应段）；二进制/演示附件走 Release。
- [ ] 确认 `release` workflow 已生成并上传 `yitian-c2-vX.Y.Z.tar.gz` 与 `SHA256SUMS`
      （tag push 自动触发；历史 tag 可 `workflow_dispatch` 指定 tag 补传）。
- [ ] 用 `gh release download vX.Y.Z` 后 `sha256sum -c SHA256SUMS` 验证附件。

## 部署（仅当 `yitian/` 代码变化）

- [ ] `python tools\_tri_check.py`（本地 / GitHub / 服务器一致）。
- [ ] `python tools\deploy_srv.py` 部署；确认服务 active、`加密后端` 与
      `结构化日志` 行正常。
- [ ] 线上抽检：`/api/v2/state`、`/console` 安全头、`/root/.yitian/logs/*` 权限 600
      且无明文 token / 口令。
- [ ] 受控端到端：临时载荷（关闭持久化/隐藏）上线 → `sysinfo` → `shell` → 清理。

## 发布后

- [ ] 更新 GitHub Release 附件（如演示文稿/校验和）。
- [ ] 若涉及安全修复：发布 Security Advisory 并在 CHANGELOG 标注。
- [ ] 运行 `python tools/check_branch_protection.py`，确认输出 `branch protection OK`。
