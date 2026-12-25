# ADR 0001 · 密码学原语迁移：现状、路线与 1.0.2 交付边界

- 状态：已采纳，分阶段执行中（1.0.2 完成 Python 侧可选标准后端）
- 日期：2026-12-25
- 对应任务书：P0-1（路线 A 为终态，路线 B 为存量过渡）

## 背景

任务书要求淘汰自研密码学，迁到平台标准库。核对 1.0.1 代码后的实际情况：

1. `yitian/common/purecrypto.py` **不是自创算法**：X25519（RFC 7748）、
   ChaCha20-Poly1305（RFC 8439）、HKDF-SHA256（RFC 5869），并且
   `tests/test_crypto.py` 有 RFC 向量。真正的风险是「纯 Python / C# / Java
   三份独立实现」带来的正确性维护、侧信道与性能，而不是算法未知。
2. 三端当前线格式相同：X25519 临时+静态两重 DH + PSK 绑定 HKDF →
   ChaCha20-Poly1305，nonce = 方向 IV(4) ‖ 单调序号(8)。
3. 存量节点在线：线上仍有 `1.0.0-cs`（v2 HELLO，无 `host_uid`）和 1.0.1
   （v3）载荷。**不能直接改线格式**，否则老载荷全部失联。
4. 平台能力边界：
   - Python 标准库没有 AEAD / X25519（只有 TLS via `ssl`、hashlib、hmac）。
   - C# 轨目标是 .NET Framework 4.0（Win10/11 自带 `csc.exe`），BCL 没有
     `AesGcm` / `ChaCha20Poly1305` / 原生 HKDF。
   - Android 轨 API 21+ 有 `AES/GCM/NoPadding`；`ChaCha20-Poly1305` 要 API 28。

## 决策：1.0.2 先做「不改线格式」的一步

- `purecrypto.py` 增加可选标准后端：装到 `cryptography`（OpenSSL 绑定）时，
  模块导入自动把 `x25519` / `x25519_base` / `aead_seal` / `aead_open` 换成
  标准库实现；HKDF/HMAC/SHA-256 本来就走 `hashlib`/`hmac`。
- 环境变量 `YJ_CRYPTO_BACKEND=auto|pure|standard` 控制；默认 `auto`。
- 纯实现保留为零依赖兜底（Linux 单文件载荷在没装 `cryptography` 的目标机上
  仍可运行）与测试对照基线。
- `tests/test_crypto_backend.py` 随机对照两套后端的 X25519 派生/ECDH 与
  AEAD 输出（含空明文、15/16/17 字节边界、4KB 载荷），并验证篡改拒绝。
- 启动日志打印当前后端；部署时在服务端安装 `cryptography` 并设
  `YJ_CRYPTO_BACKEND=standard` 时，如果库缺失会启动即报错。

结果：协议版本未变，1.0.0 / 1.0.1 载荷、C# / Java / Python 三端可继续混跑；
服务端与「装了 cryptography 的 Linux 载荷」用上 OpenSSL 的 X25519 与
ChaCha20-Poly1305。

## 尚未完成（不能靠改一个文件解决的部分）

1. C# 轨替换为标准原语：需要先决定目标框架——升级到 .NET 8 单文件发布
   （体积、免安装运行时、csc 构建链全变）或在 .NET Framework 4.0 下 P/Invoke
   Windows CNG（`BCrypt` AES-GCM / ChaCha20-Poly1305，Windows 10+ 才有
   ChaCha20）。这是产品取舍，不是纯重构。
2. Android 轨切换：API 21+ 可切 AES-256-GCM，但需要线格式新套件与协商。
3. 协议套件协商（路线 B）：新协议版本（如 v4 HELLO 尾部追加 suite id），
   服务端双栈解析并按套件选解密器，记录旧套件流量，设定下线窗口；然后才能
   让三端在同一条连接上统一走标准 AEAD。
4. 彻底删除 `purecrypto` 自研数学实现：必须等 1–3 完成且存量载荷全部淘汰。

## 红线（后续批次继续遵守）

- 同一密钥下 nonce 绝对唯一：方向 IV + 单调序号，序号在 AEAD 认证范围内。
- 双向密钥分离；PSK 必须进入 KDF；所有密钥/Tag/口令比较用恒定时间函数。
- 协议头关键字段（版本、方向、序号）绑定进 AAD；解密失败统一泛化错误。
- 任何套件升级都不得静默降级：服务端记录并最终拒绝旧套件。

## 参考

- 任务书第三部分：路线 A（自研协议层 + 标准原语）为终态，路线 B 为存量过渡。
- 本仓库 `tests/test_crypto.py`（RFC 向量）、`tests/test_crypto_backend.py`（后端对照）。
