# tools/ 工具分类清单（P0-4，1.0.4）

原则：按**引用关系与职责**三分类，不按「下划线 = 临时」一刀切。
本次不扫描/改写 git 历史，不做任何历史凭据清理。

## A 类 · 保留在 `tools/` 并作为正式工具维护

| 脚本 | 职责 | 保留原因 |
|---|---|---|
| `_env.py` | `.env` / 环境变量读取（`need()` / `opt()` / `Ssh`） | `deploy_srv.py` / `verify_deploy.py` / `build_cs.py` / `_tri_check.py` 直接 import，不可改名 |
| `_tri_check.py` | 本地 / GitHub / 服务器三方内容一致性校验 | 发布收口入口，被 docs / CHANGELOG 引用 |
| `_tri_console.py` | `console.html` 单文件三方一致性校验 | 控制台单独盯防 |
| `_publish_audit.py` | 发布前对 `git ls-files` 跟踪文件做敏感串扫描 | 发布门禁 |
| `secret_scan.py` | 新增：敏感串/临时路径门禁（`--tracked` / `--staged`，不回溯历史） | CI 与 pre-commit 共用 |
| `build_cs.py` | C# 载荷构建（含 `remote=` 跨机构建） | README 工作流 |
| `deploy_srv.py` | 远程部署（幂等） | 线上发布入口 |
| `verify_deploy.py` | 部署后端到端自检 | 发布验证 |
| `install_refs.py` | 服务器装 Mono / 微软引用程序集 | 远端 C# 构建依赖 |
| `audit.py` / `xaudit.py` | 静态审计 / 前后端路由与配置对账 | 质量检查 |
| `chk.py` | 抽出 `console.html` 内联 JS 做语法校验 + 重复函数/缺失 id 检查 | 控制台校验 |
| `codegen/gen_protocol.py` | 协议 SSOT 生成器（`--check` 进 CI） | P1-4 代码生成 |

## B 类 · 移入 `tools/local/` 并忽略（个人工作流 / 一次性排查脚本）

以下脚本仅在个人开发流或一次性排障时使用，已移出跟踪（`.gitignore` 增加
`tools/local/`）。移动时对 `__file__` 路径推导统一多退一级，保证本机仍可运行。

| 脚本 | 用途 |
|---|---|
| `_gh_check_token.py` / `_gh_device.py` / `_gh_final_verify.py` | GitHub token / device flow / 发布核对 |
| `_gh_private.py` / `_gh_push.py` / `_gh_verify.py` | GitHub 私有库设置 / API 推送备用通道 / 文件核对 |
| `_push.py` | 单文件推送小工具 |
| `_ui_check.py` / `_ui_shot.py` / `_check_console.py` | 控制台页面元素检查 / 截图 / 控制台静态检查 |
| `_stat.py` / `_smoke.py` / `_lint.py` | 代码统计 / 冒烟 / lint 辅助 |
| `_cs_check.py` / `_evt_verify.py` | C# 编译检查 / WMI 事件订阅验证 |
| `persist_demo.py` | 持久化演示脚本 |
| `_local_scan.py` | 旧版本地敏感串扫描（由 `tools/secret_scan.py` 取代） |

## C 类 · 删除

无。未发现「确认已被 CI/测试替代且零引用、必须删除」的脚本；B 类脚本保留在
本机 `tools/local/`，需要时可查 git 历史或本地文件。

## 防线

- `.pre-commit-config.yaml`：`python tools/secret_scan.py --staged`（可选安装
  `pre-commit` 后 `pre-commit install`）。
- CI：`python tools/secret_scan.py --tracked`。
- `secret_scan.py` 只输出「文件 + 规则名」，不回显明文；不读取 git 历史对象。
- `tests/test_multi_session.py` 里原开发机主机名的测试夹具已改成 `HOST-A` / `HOST-B`。

## 验证

```powershell
python tools\secret_scan.py --tracked
python tools\_tri_check.py
python tools\codegen\gen_protocol.py --check
git status --ignored --short tools/local   # 应显示 !! tools/local/
```
