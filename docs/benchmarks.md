# 基准与长稳（P2-5）

工具：[tools/bench.py](../tools/bench.py)。全程只连本机回环：临时目录起 team server
（TCP + API），由 `tests/helpers/mkpayload.py` 生成真实 Python 会话载荷并启动子进程，
循环打 `GET /api/v2/state` 与 `shell echo BENCH_OK` 任务 round-trip。

## 运行

```powershell
python tools\bench.py --duration 30 --out bench_30s.json          # 冒烟
python tools\bench.py --duration 7200 --out bench_2h.json         # 2 小时
python tools\bench.py --duration 86400 --out bench_24h.json       # 24 小时
python tools\bench.py --duration 10 --tasks-per-sec 50            # 更密的任务
```

输出 JSON 字段：`ok`、`duration_s`、`api_requests/api_errors`、`api_latency_ms{p50,p95,p99}`、
`tasks_ok/tasks_err`、`task_latency_ms{...}`、`rss_mb{start,end,delta,peak}`、
`handles{start,end,delta}`、`errors[]`。任何错误都会使退出码非 0。

## 长稳判读建议

- 2h/24h 运行的 `api_errors`、`tasks_err` 必须为 0；`errors[]` 给出前 20 条原因。
- `rss_mb.delta` 与 `handles.delta` 不应持续单调上升；短时抖动看 `peak` 与基线对比。
- 记录每次运行的 JSON 到 Release 附件或 issue，作为后续版本对比基线。

## 基准留档（1.0.5 开发机 · Windows · Python 3.12 · 本地回环）

每次提交 CI 只跑 3 秒冒烟（`quality gates` job），2h/24h 由维护者按上表手工执行并留档。
开发机 10 秒冒烟（`--duration 10`）实测：

- API `GET /api/v2/state`：p50 ≈ 14 ms，p95 ≈ 29 ms（本地同进程回环 + urllib 每次新建连接）；
- 任务 round-trip（Python 会话，每次提交后 10ms 轮询）：p50 ≈ 78 ms，p95 ≈ 91 ms；
- 进程 RSS 约 43→46 MB（3 秒 28 个任务后 +2.8 MB），句柄 260→314（含预热/线程池首次创建，长稳应看趋势而非首秒）。

> 具体数值随机器负载波动，以上为量级参考；以 `--out` 的实际 JSON 为准。
