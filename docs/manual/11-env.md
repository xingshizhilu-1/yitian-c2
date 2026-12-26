> 所属：[完整使用手册](../manual.md) · 章节：附录 C/D · 环境依赖与凭据环境变量

# 附录 C · 环境依赖

| 包 | 用途 | 不装会怎样 |
|---|---|---|
| （无） | 服务端核心 | — |
| `pillow` | 截屏 / 图标处理 | `screenshot` 返回「不可用」 |
| `cryptography` | X25519 / ChaCha20-Poly1305 标准后端（服务端、Linux 轨） | 自动退回纯 Python 实现，仍可运行，只是慢一些 |
| `paramiko` | `deploy_srv.py` 部署 | 部署脚本用不了 |
| `pytest` | 不需要 | 测试是脚本式，直接 `python tests\test_xxx.py` |

安装（CI/本地统一，带哈希校验）：`python -m pip install --require-hashes -r requirements-dev.lock`
运行期只要可选依赖时：`python -m pip install --require-hashes -r requirements.lock`

# 附录 D · 凭据与环境变量

仓库里不存任何口令、IP、token。涉及真实环境的脚本都从环境变量读，
模板见 `.env.example`：

```powershell
Copy-Item .env.example .env      # 填好值；.env 已被 .gitignore 排除
```

| 变量 | 用途 |
|---|---|
| `YJ_HOST` / `YJ_SSH_PORT` / `YJ_SSH_USER` / `YJ_SSH_PWD` | `deploy_srv.py`、`verify_deploy.py` 的 SSH 目标 |
| `YJ_API` | 控制台基地址，如 `http://127.0.0.1:5000` |
| `YJ_API_PWD` | 控制台登录口令 |
| `YJ_API_TOKEN` | API Bearer Token（见 `~/.yitian/server.json`） |
| `YJ_PAYLOAD_HOST` | 生成载荷时默认填入的回连地址 |
| `YJ_KS_PASS` | APK 签名 keystore 口令；留空则按项目路径哈希派生 |

`tools/_env.py` 提供 `need()` / `opt()`，不给默认值兜底：漏填就 `SystemExit(2)`
并打印变量名。留默认值的后果是脚本安静地往错误的机器上推代码，比直接报错难查。
