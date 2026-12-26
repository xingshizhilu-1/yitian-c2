# ADR 0001 · 密码学原语迁移：现状、路线与交付记录

- 状态：**已采纳并落地**（2026-12-26 业主批准 D1–D3；1.0.6 完成三端 v4 编码）
- 日期：2026-12-25（1.0.2）；2026-12-26 增补 1.0.4 决策记录；2026-12-26 标记 Accepted（1.0.6 实现）
- 对应任务书：P0-1

> **实现记录（1.0.6）**：D1 保持 .NET Framework 4.0 + Windows CNG BCrypt P/Invoke；
> D2 标准套件 0x02 = ECDH P-256 + HKDF-SHA256 + AES-256-GCM；D3 protocol v4 字段与 legacy
> 并存（v2/v3 继续可用，新载荷默认 v4）。线格式：HELLO/ACK 各 117 字节，格式与密钥派生
> 见 CHANGELOG 1.0.6 与 `tests/test_protocol_v4.py`。以下决策记录保留作历史记录。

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

---

# 1.0.4 决策记录（已采纳；对应任务书 P0-1）

> 业主已明确「旧载荷不要也罢」：v2/v3 存量兼容可以设定明确的短过渡窗口，
> 不再作为永久约束；但 1.0.x 版本内仍保持 v2/v3 可用（避免 1.0.3 线上载荷
> 立刻失效），破坏性切换只进入 1.0.6 / 2.0.0。

## 已采纳的三项决策（D1–D3）

### D1 · Windows C# 轨目标框架

| 选项 | 做法 | 代价 | 结论 |
|---|---|---|---|
| **W-A（推荐）** | 保持 `.NET Framework 4.0` 目标；新密码套件通过 Windows CNG `BCrypt` P/Invoke 调用系统 AES-256-GCM（`BCRYPT_CHAIN_MODE_GCM`）与 ECDH P-256 | 需要 P/Invoke 胶水代码（约 150~250 行）；新套件要求 Win10 1709+（更老系统自动拒绝 v4、保留 legacy 套件或淘汰） | **推荐**：载荷体积维持百 KB 级、Win7/10/11 兼容与现有 csc 构建链不变 |
| W-B | 迁移到 .NET 8 单文件自包含或 framework-dependent | 自包含体积 60MB+；framework-dependent 要求目标装 .NET 8 Desktop Runtime；构建链改为 dotnet SDK | 仅在业主接受体积/运行时依赖时选；与「小体积载荷」定位冲突 |

**建议决议：W-A。**

### D2 · 标准套件（protocol v4 / `crypto_suite = 0x02`）的算法组合

推荐 **ECDH P-256（双重：临时-临时 + 临时-静态）+ HKDF-SHA256 + AES-256-GCM**，
保留现有握手状态机与 PSK 绑定方式（PSK 进 IKM、transcript HMAC 不变）：

- Android API 21+ 的 JCA 自带 `KeyAgreement("ECDH")` 与 `AES/GCM/NoPadding`；
  X25519 在 Android JCA 要 API 31+，ChaCha20-Poly1305 要 API 28+，都不满足
  「Android 5.0+」的既定目标；P-256 + AES-GCM 是唯一三端平台库都原生覆盖的组合。
- Windows CNG 原生支持 P-256 ECDH 与 AES-GCM（Win7+ SP1 + 平台更新即可）；
  Python 端 `cryptography` 原生支持（服务端 / Linux 载荷）。
- 服务端保留原 X25519 静态私钥服务 v2/v3（legacy suite `0x01`）；v4 另生成/
  配置 P-256 静态密钥（`server_p256.key`），两套密钥并存直到 legacy 下线。
- 原先手写的 X25519 / ChaCha20-Poly1305 只在 legacy 套件保留；legacy 关闭开关
  建议 `YJ_LEGACY_PROTOCOL=0`（默认开，1.0.6 起可关，2.0.0 删除）。

### D3 · 协议 v4 字段与过渡窗口（写入 `spec/protocol.json` 的下一版清单）

1. `protocol_version_suite = 4`；
2. `crypto_suite` 标识：`0x01 = legacy_x25519_chacha20`、
   `0x02 = standard_p256_aes256gcm`；
3. v4 `HELLO`：沿用 v3 布局（MAGIC 2 + ver 1 + 客户临时公钥 32 + c_nonce 16 +
   build_id 16 + host_uid 16），尾部追加 **suite_id 1 字节**（总长 84）；
   若 P-256 压缩公钥 33 字节则另立 `hello_len_v4`，由 spec 显式声明；
4. `ACK`：回显 ver + suite（新长度由 spec 声明），proof 仍为 HMAC(psk, transcript)；
5. `MAX_FRAME / 回放窗口 / 乱序窗口 / 消息类型 / 任务状态` 不变；
6. 服务端日志对所有 legacy suite 连接打 `legacy_crypto=true` 字段并计数
   （结构化日志已具备），达到下线日期或开关关闭后直接拒绝 v2/v3；
7. 过渡窗口建议：v4 上线后保留 legacy 一个次版本（约 4 周）→ 1.1.x 默认关
   legacy（可由配置临时打开）→ 2.0.0 删除 legacy 代码与 `purecrypto` 手写原语。

## 进入 P0-1 编码阶段的准入条件（DoD）

- [x] 业主对 D1（W-A / W-B）、D2（P-256 + AES-256-GCM）、D3（v4 字段与窗口）已确认；
- [ ] `spec/protocol.json` 增加 suite 字段并重新生成三端常量（P1-4 链路已就绪）；
- [ ] `tests/test_protocol_vectors.py` 的 Java / C# 向量对拍扩展到 v4 套件；
- [ ] 服务端双栈（legacy + v4）与 legacy 关闭开关的回归用例先行合入；
- [ ] 新套件三端互操作测试通过后，才允许改 `YjCrypto.cs` / `Crypto.java` /
      `purecrypto.py` 的实现路径。

> 本 1.0.4 批**不修改** `YjCrypto.cs`、`Crypto.java`、`purecrypto.py` 与线上
> 字节格式；本 ADR 状态为 Accepted（1.0.6 三端落地，1.0.9 完成口径收口）。
