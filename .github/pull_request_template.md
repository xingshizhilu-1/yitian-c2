## 改动说明

<!-- 改了什么、为什么改。纯搬运拆分请与行为变更分开提 PR。 -->

## 检查清单

- [ ] `python tests\helpers\runall.py` 通过
- [ ] `YJ_CRYPTO_BACKEND=pure` 与 `standard` 两种后端均验证（或说明仅影响文档/CI）
- [ ] 协议常量变更：只改 `spec/protocol.json` 并运行 `gen_protocol.py`（`--check` 通过）
- [ ] `python tools\secret_scan.py --tracked` 通过
- [ ] `python tools\quality_gate.py` 通过（未新增超复杂度函数/未让大文件继续变大）
- [ ] 已更新 `CHANGELOG.md`
- [ ] 安全边界变更（鉴权/CORS/请求体/脱敏/协议）已说明影响与测试证据

## 测试证据

<!-- 贴关键输出/截图；说明未跑的检查及原因 -->
