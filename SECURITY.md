# 安全策略

## 支持范围

| 版本 | 是否接收安全修复 |
|---|---|
| 1.3.x（当前 1.3.12） | 是 |
| <= 1.0.x | 否（请升级） |

## 报告漏洞

请**不要**在公开 Issue 中披露未修复漏洞的细节或利用代码。优先使用 GitHub 私密
漏洞报告：

1. 打开仓库的 **Security → Advisories → Report a vulnerability**
   （<https://github.com/xingshizhilu-1/yitian-c2/security/advisories/new>）；
2. 或在 GitHub 上私信维护者 `@xingshizhilu-1`。

报告中请尽量包含：

- 受影响版本 / commit、模块与入口（如 `yitian/server/api/`、`listeners.py`）；
- 复现步骤或 PoC（在隔离环境验证，不要针对第三方系统）；
- 影响评估（远程/本地、是否需要登录、是否需要目标交互）；
- 建议修复方向（可选）。

## 响应时效

| 阶段 | 目标时间 |
|---|---|
| 确认收到并给出初步分级 | 3 个工作日内 |
| 高危问题修复或缓解方案 | 7 个工作日内 |
| 中低危问题 | 下一个修订版本 |

修复发布后会在 [CHANGELOG.md](CHANGELOG.md) 与 GitHub Security Advisory 中致谢
（如你希望匿名请注明）。

## 安全基线（维护者自查）

- 凭据不入库：`secret_scan.py --tracked/--staged` 已在 CI 与 pre-commit 中启用；
  `.env`、`*.jks`、`*.key` 均在 `.gitignore` 中。
- 管理面：默认无 CORS 通配、请求体默认 32MB 上限（`cors_origins` / `max_body_mb`
  可配，改动需评估）；登录 15 分钟 10 次锁定；API 使用 Bearer 恒定时间比较。
- 日志：启动与运行期日志中的 token / 口令 / SOCKS 密码统一脱敏；`logs/` 文件 600。
- 依赖：CI 从带哈希的 `requirements-dev.lock` 安装；升级依赖走 PR 并重新
  `python tools/lock_deps.py`。

## 授权使用声明

本项目仅用于**授权的安全测试、研究与防御性评估**。使用者必须遵守所在地区法律
与目标系统授权范围；因未授权使用造成的后果由使用者自行承担。
