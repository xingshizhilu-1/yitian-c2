# 文档索引

## 项目入口

- [README](../README.md)：项目概览、快速开始、质量与治理
- [完整使用手册目录](manual.md)：已按章节拆分到 `docs/manual/`（01-quickstart … 11-env，共 11 章）
- [更新日志](../CHANGELOG.md)
- [许可证（MIT）](../LICENSE)

## 接口与协议

- [API v2 接入文档](api-v2.md)：`/api/v2/*` REST/WS 契约、认证、字段与最小客户端
- [架构与分层](architecture.md)：四层模型、模块地图、依赖方向（`tools/arch_check.py` 门禁）、关键调用链、架构债务
- [协议 SSOT](../spec/protocol.json)：MAGIC / 版本 / 长度 / 消息类型 / 任务状态 / 窗口常量的唯一来源
- [协议黄金向量](../spec/test_vectors.json)：sid/sid2/sid3、PSK、frame 的跨端对拍数据
- [ADR 0001 · 密码学迁移](adr/0001-crypto-migration.md)：2.0 终态路线、D1–D3 已采纳并落地（1.0.6）
- [ADR 0002 · 分层解耦与依赖方向](adr/0002-layering.md)：1.1.2 拆环决策、允许的延迟 import、门禁规则

## 工程治理

- [SECURITY.md](../SECURITY.md)：支持版本、私密漏洞报告渠道、响应时效、安全基线
- [CONTRIBUTING.md](../CONTRIBUTING.md)：环境、本地检查、代码规范、PR 要求
- [RELEASE_CHECKLIST.md](../RELEASE_CHECKLIST.md)：发布前/发布/部署/发布后检查单
- [tools 工具分类清单](tools-inventory.md)：A 类正式工具、B 类 `tools/local/`、C 类删除
- [GitHub PR 模板](../.github/pull_request_template.md) · [Issue 模板](../.github/ISSUE_TEMPLATE/)
- [CODEOWNERS](../.github/CODEOWNERS)：高风险目录强制维护者审阅

## 其他

- 产品介绍演示文稿（20 页）在 Release 附件：
  [yitian-product-intro.pptx · v1.0.4](https://github.com/xingshizhilu-1/yitian-c2/releases/download/v1.0.4/yitian-product-intro.pptx)
