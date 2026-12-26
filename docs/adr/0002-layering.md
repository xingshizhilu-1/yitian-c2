# ADR 0002 · 分层解耦与依赖方向（1.1.2）

- 状态：Accepted
- 日期：2026-12-26
- 相关：`docs/architecture.md`、`tools/arch_check.py`、`tests/test_architecture.py`

## 背景

1.1.1 完成多轮巨石拆分后，出现三类结构问题：

1. `implant/agent.py` 既是门面又定义 `CHUNK/READ_TIMEOUT/cfg_int/_render_help`，
   `transports/executor/agent_core` 反向 import 它，形成 `agent ↔ agent_core ↔ executor ↔ transports`
   四模块加载期循环（靠底部 import 侥幸可运行，但直接 import 子模块会半初始化失败）。
2. `ops.py` 同时承担共享状态、`persist()` 编排与兼容门面，与 `ops_win/ops_linux/ops_lifecycle/
   ops_hide/ops_spread` 形成 6 模块循环。
3. `cs_builder` 与 `cs_packer` 互相 import（加壳器反向引用构建器里的 `find_csc/find_refs`）。

同时缺少自动化的依赖方向约束，拆分容易再次退化为网状依赖。

## 决策

1. **四层结构**：L1 内核 `yitian.common` → L2 域服务（`server` 域模块 + `implant` 运行时/执行器/ops
   实现）→ L3 入口适配（`server.api/*`、`server.cli*`、`implant.agent`/`agent_core`）→ L4 客户端/控制台。
   依赖只允许向下，同层仅单向。
2. **拆环**：
   - 新增 `implant/runtime.py`，放共享常量/帮助文本；`agent.py` 变薄门面（113 行）。
   - 新增 `implant/ops_common.py`（共享状态/辅助，叶子）、`implant/ops_persist.py`（安装编排）；
     `ops.py` 仅兼容导出（31 行）；子模块只依赖 `ops_common` 或单向依赖。
   - 新增 `server/cs_toolchain.py`（csc/mcs、引用程序集发现）；`cs_builder` 与 `cs_packer` 都只依赖它。
3. **允许的延迟 import**：函数内 import 不参与加载期依赖图，可作为拆环手段（如 `protocol_v4` 取
   `ProtocolError`、`ops_lifecycle.repair_missing` 取 `persist`）。
4. **自动门禁**：`tools/arch_check.py` 校验 R1–R5（见 `docs/architecture.md`），并接入 CI `quality gates`；
   `tests/test_architecture.py` 既验证当前代码通过，也验证循环检测器能识别合成环。

## 后果

- 正向：模块级依赖图无环（80 模块，0 环）；植入体子模块可独立 import/单测；CLI/API 入口层可独立演进；
  `agent.py`/`ops.py` 成为可读的门面，职责边界清晰；架构回退会在 CI 直接失败。
- 代价/约束：新增模块需遵守层规则；`api`/`cli` 之外的 server 模块不能 import API；新增共享代码应放到
  所属层的公共模块（如 `implant/runtime.py`、`ops_common.py`、`cs_toolchain.py`），不要塞回门面。
- 未在本次解决：`TeamServer` 编排中心化、API 直接 import 域模块、`config.py` 混合 Config/BuildSpec、
  `protocol_v4` 延迟取异常类型、C# `Executor` 六 partial 体量、控制台经典脚本全局共享——列入
  `docs/architecture.md` §6 债务清单，后续迭代处理。
