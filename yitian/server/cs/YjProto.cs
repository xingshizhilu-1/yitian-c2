// 倚天剑 C# 植入体：编解码 + 协议层。
//
// 必须与 Python 侧字节级一致：
//   yitian/common/codec.py     mini-msgpack
//   yitian/common/protocol.py  握手 / 分帧 / SecureChannel
//
// 协议是纯字节流契约，服务端完全不知道对端是什么语言。C# 侧只要复刻标签
// 字节、varint 编码、握手长度、HKDF 参数与 nonce 拼接顺序，就能与 Python
// 服务端完成同一套 X25519 + ChaCha20-Poly1305 握手。

using System;
using System.Collections.Generic;
using System.IO;
using System.Text;

namespace Yj
{
    // ================================================================ 编解码 ==
    public static class Codec
    {
        public const byte T_NONE = 0x00, T_FALSE = 0x01, T_TRUE = 0x02, T_INT = 0x03,
                          T_F64 = 0x04, T_STR = 0x05, T_BYTES = 0x06, T_LIST = 0x07,
                          T_DICT = 0x08, T_UINT = 0x09;

        static void Wv(MemoryStream ms, ulong n)
        {
            while (true)
            {
                byte b = (byte)(n & 0x7F);
                n >>= 7;
                if (n != 0) ms.WriteByte((byte)(b | 0x80));
                else { ms.WriteByte(b); return; }
            }
        }

        static ulong Rv(byte[] buf, ref int i)
        {
            int shift = 0;
            ulong val = 0;
            while (true)
            {
                if (i >= buf.Length) throw new InvalidDataException("varint 截断");
                byte b = buf[i++];
                // 必须在移位之前拦。C# 对 ulong 的移位按 & 0x3F 取模：shift
                // 走到 70 时实际只左移 6 位，不报错、静默算出一个错误的数。
                // Python 侧 codec.py 对同一串字节会正常抛 CodecError，两端行为
                // 必须一致，否则畸形帧在 C# 端被解析成垃圾值继续执行。
                if (shift >= 64) throw new InvalidDataException("varint 溢出");
                val |= (ulong)(b & 0x7F) << shift;
                if ((b & 0x80) == 0) return val;
                shift += 7;
            }
        }

        public static void Pack(object obj, MemoryStream ms)
        {
            if (obj == null) { ms.WriteByte(T_NONE); return; }
            if (obj is bool) { ms.WriteByte((bool)obj ? T_TRUE : T_FALSE); return; }
            if (obj is int) { Pack((long)(int)obj, ms); return; }
            if (obj is uint) { Pack((long)(uint)obj, ms); return; }
            if (obj is long)
            {
                long v = (long)obj;
                if (v >= 0) { ms.WriteByte(T_UINT); Wv(ms, (ulong)v); }
                else { ms.WriteByte(T_INT); Wv(ms, (ulong)((-v << 1) - 1)); }
                return;
            }
            if (obj is ulong) { ms.WriteByte(T_UINT); Wv(ms, (ulong)obj); return; }
            if (obj is double)
            {
                ms.WriteByte(T_F64);
                byte[] b = BitConverter.GetBytes((double)obj);
                if (!BitConverter.IsLittleEndian) Array.Reverse(b);
                ms.Write(b, 0, 8);
                return;
            }
            if (obj is string)
            {
                byte[] raw = Encoding.UTF8.GetBytes((string)obj);
                ms.WriteByte(T_STR);
                Wv(ms, (ulong)raw.Length);
                ms.Write(raw, 0, raw.Length);
                return;
            }
            if (obj is byte[])
            {
                byte[] raw = (byte[])obj;
                ms.WriteByte(T_BYTES);
                Wv(ms, (ulong)raw.Length);
                ms.Write(raw, 0, raw.Length);
                return;
            }
            if (obj is System.Collections.IList)
            {
                var list = (System.Collections.IList)obj;
                ms.WriteByte(T_LIST);
                Wv(ms, (ulong)list.Count);
                foreach (var it in list) Pack(it, ms);
                return;
            }
            if (obj is IDictionary<string, object>)
            {
                var d = (IDictionary<string, object>)obj;
                ms.WriteByte(T_DICT);
                Wv(ms, (ulong)d.Count);
                foreach (var kv in d) { Pack(kv.Key, ms); Pack(kv.Value, ms); }
                return;
            }
            if (obj is IDictionary<object, object>)
            {
                var d = (IDictionary<object, object>)obj;
                ms.WriteByte(T_DICT);
                Wv(ms, (ulong)d.Count);
                foreach (var kv in d) { Pack(kv.Key, ms); Pack(kv.Value, ms); }
                return;
            }
            throw new InvalidDataException("不支持的类型: " + obj.GetType().Name);
        }

        public static byte[] Pack(object obj)
        {
            using (var ms = new MemoryStream())
            {
                Pack(obj, ms);
                return ms.ToArray();
            }
        }

        public static object Unpack(byte[] buf, ref int i)
        {
            return Unpack(buf, ref i, 0);
        }

        // 嵌套深度上限。Unpack 是递归下降，而 T_LIST / T_DICT 的嵌套层数完全
        // 由对端控制，一条构造好的 32MB 帧可以嵌套几十万层，直接把栈打爆。
        // .NET 的 StackOverflowException 不可捕获，进程当场消失且没有日志，
        // 从操作员视角看就是掉线了而且再也回不来。必须在递归入口设闸。
        const int MAX_DEPTH = 32;

        static object Unpack(byte[] buf, ref int i, int depth)
        {
            if (depth > MAX_DEPTH)
                throw new InvalidDataException("嵌套过深: " + depth);
            if (i >= buf.Length) throw new InvalidDataException("缓冲区截断");
            byte tag = buf[i++];
            switch (tag)
            {
                case T_NONE: return null;
                case T_FALSE: return false;
                case T_TRUE: return true;
                case T_INT:
                    {
                        ulong n = Rv(buf, ref i);
                        return (long)-((long)(n + 1) >> 1);
                    }
                case T_UINT:
                    {
                        ulong n = Rv(buf, ref i);
                        if (n <= long.MaxValue) return (long)n;
                        return n;
                    }
                case T_F64:
                    {
                        if (i + 8 > buf.Length) throw new InvalidDataException("float 截断");
                        byte[] b = new byte[8];
                        Buffer.BlockCopy(buf, i, b, 0, 8);
                        if (!BitConverter.IsLittleEndian) Array.Reverse(b);
                        i += 8;
                        return BitConverter.ToDouble(b, 0);
                    }
                case T_STR:
                case T_BYTES:
                    {
                        ulong n = Rv(buf, ref i);
                        // 必须用 long 比较、且在分配之前校验。
                        // 早期写法 `if (i + (int)n > buf.Length)` 有两个洞：
                        //   * n 是 ulong，(int)n 在 n > int.MaxValue 时回绕成
                        //     负数，判断永远成立不了；
                        //   * i + (int)n 本身还会 int 溢出再绕回来。
                        // 于是 `new byte[n]` 按声明值申请内存，一条声明长度 4GB
                        // 的畸形帧就能让 32 位目标 OOM 崩溃。
                        if (n > (ulong)(buf.Length - i))
                            throw new InvalidDataException("blob 截断");
                        int len = (int)n;
                        byte[] raw = new byte[len];
                        Buffer.BlockCopy(buf, i, raw, 0, len);
                        i += len;
                        if (tag == T_STR) return Encoding.UTF8.GetString(raw);
                        return raw;
                    }
                case T_LIST:
                    {
                        ulong n = Rv(buf, ref i);
                        // 容器长度同样要先按「剩余字节数」卡一道：
                        // 每个元素至少占 1 字节 tag，所以 n 不可能超过剩余长度。
                        // 不加这一条，`new List<object>((int)n)` 会先按声明值
                        // 预分配，畸形帧直接吃满内存。
                        if (n > (ulong)(buf.Length - i))
                            throw new InvalidDataException("list 长度越界");
                        var arr = new List<object>((int)n);
                        for (ulong k = 0; k < n; k++) arr.Add(Unpack(buf, ref i, depth + 1));
                        return arr;
                    }
                case T_DICT:
                    {
                        ulong n = Rv(buf, ref i);
                        if (n > (ulong)(buf.Length - i) / 2)
                            throw new InvalidDataException("dict 长度越界");
                        var d = new Dictionary<string, object>((int)n);
                        for (ulong k = 0; k < n; k++)
                        {
                            object key = Unpack(buf, ref i, depth + 1);
                            object val = Unpack(buf, ref i, depth + 1);
                            d[key == null ? "" : key.ToString()] = val;
                        }
                        return d;
                    }
            }
            throw new InvalidDataException("未知标签 0x" + tag.ToString("x2"));
        }

        public static object Unpack(byte[] buf)
        {
            int i = 0;
            object v = Unpack(buf, ref i);
            if (i != buf.Length)
                throw new InvalidDataException("尾部残留 " + (buf.Length - i) + " 字节");
            return v;
        }
    }

    // ================================================================ 协议 ==
    public class ProtocolException : Exception
    {
        public ProtocolException(string m) : base(m) { }
    }

    public class SecureChannel
    {
        // 常量由 spec/protocol.json 生成到 ProtoGen（P1-4 SSOT），不在此手写。
        public const int MAX_FRAME = ProtoGen.MAX_FRAME;
        static readonly byte[] MAGIC = ProtoGen.MAGIC;

        public byte[] TxKey, RxKey, TxIv, RxIv;
        public ulong TxSeq, RxSeq;
        ulong RxSeen;
        ulong RxWindow;
        public bool IsServer;

        // 序列号自增必须串行。
        //
        // TxSeq++ 不是原子操作，而一个会话上可能有多个线程同时发包：TCP 侧的
        // 心跳线程 + 每条 SOCKS 流转发线程、HTTP 侧的并发轮询，都会走到 Seal。
        // 两个线程读到同一个 TxSeq 就会用同一个 nonce 加密两段不同明文，
        // ChaCha20-Poly1305 下把两条密文异或就能还原明文；接收侧还会因为
        // RxSeq 竞态把正常帧判成重放丢弃。
        //
        // 早期要求每个调用方自己去拿 EvasionDeep.Xz，结果 HTTP 侧漏了。靠调用方
        // 记得加锁这种约定迟早会漏，所以直接锁在 Seal/Open 内部。
        readonly object _cryptLock = new object();

        byte[] Nonce(byte[] iv, ulong seq)
        {
            byte[] n = new byte[12];
            Buffer.BlockCopy(iv, 0, n, 0, 4);
            for (int i = 0; i < 8; i++)
                n[4 + i] = (byte)((seq >> (56 - 8 * i)) & 0xFF);
            return n;
        }

        static byte[] Aad(bool server) { return Crypt.Cat(MAGIC, new byte[] { server ? (byte)'S' : (byte)'C' }); }

        /// <summary>加密并加分帧头（uint32 大端长度）。</summary>
        public virtual byte[] Seal(byte[] payload)
        {
            // 判的是「密文长度」而不是明文长度。AEAD 尾巴固定 16 字节，
            // 所以明文落在 (MAX_FRAME-16, MAX_FRAME] 这一小段的帧，
            // 本端能发、对端按帧头一算就超限必拒，表现为大文件分片
            // 的最后一帧莫名丢失，且两端都不报错，极难定位。
            if (payload.Length + 16 > MAX_FRAME)
                throw new ProtocolException("帧过大: " + payload.Length);
            byte[] ct;
            // 只把「取序号 + 加密」关进临界区。外面可能还有一把
            // sleep-mask 的锁（EvasionDeep.Xz），那把锁在休眠期会被持很久，
            // 网络写绝对不能放在里面（见 SendFrame 的注释）。
            lock (_cryptLock)
            {
                ct = Crypt.AeadSeal(TxKey, Nonce(TxIv, TxSeq), payload, Aad(IsServer));
                TxSeq++;
            }
            byte[] outb = new byte[4 + ct.Length];
            outb[0] = (byte)((ct.Length >> 24) & 0xFF);
            outb[1] = (byte)((ct.Length >> 16) & 0xFF);
            outb[2] = (byte)((ct.Length >> 8) & 0xFF);
            outb[3] = (byte)(ct.Length & 0xFF);
            Buffer.BlockCopy(ct, 0, outb, 4, ct.Length);
            return outb;
        }

        /// <summary>解密单个已去帧头的密文块。失败返回 null。</summary>
        public virtual byte[] Open(byte[] sealed_)
        {
            if (sealed_.Length < 16) return null;
            byte[] aad = Aad(!IsServer);
            // 整个「试序号 + 更新窗口」都在锁内：RxSeq / RxWindow 是无锁字段，
            // 两个线程同时进来会互相踩掉对方的 MarkSeen，把已解出的帧再判成
            // 重放，或者把本该接受的帧拒掉。
            //
            // 乱序回溯最多 64 次 AEAD 解密且全程持锁，所以窗口收到 16。64 次
            // ChaCha20+Poly1305 在低端目标机上要几毫秒，配合发送侧的锁就是
            // 全局串行点；而 HTTP 并发轮询的实际乱序深度很少超过 4~8（一条
            // 会话在途请求数就那么几条），16 足够覆盖。
            const int REORDER_WINDOW = ProtoGen.REORDER_WINDOW;
            lock (_cryptLock)
            {
                byte[] pt = Crypt.AeadOpen(RxKey, Nonce(RxIv, RxSeq), sealed_, aad);
                if (pt != null) { MarkSeen(RxSeq); RxSeq++; return pt; }
                for (int back = 1; back <= REORDER_WINDOW; back++)
                {
                    if (RxSeq < (ulong)back) break;
                    ulong cand = RxSeq - (ulong)back;
                    if (AlreadySeen(cand)) continue;
                    pt = Crypt.AeadOpen(RxKey, Nonce(RxIv, cand), sealed_, aad);
                    if (pt == null) continue;
                    MarkSeen(cand);
                    return pt;
                }
            }
            return null;
        }

        bool AlreadySeen(ulong seq)
        {
            if (seq > RxSeen) return false;
            if (RxSeen - seq >= 64) return true;
            return (RxWindow & ((ulong)1 << (int)(RxSeen - seq))) != 0;
        }

        void MarkSeen(ulong seq)
        {
            if (seq > RxSeen)
            {
                ulong shift = seq - RxSeen;
                RxWindow = (shift >= 64) ? 1UL : ((RxWindow << (int)shift) | 1UL);
                RxSeen = seq;
            }
            else
            {
                RxWindow |= (ulong)1 << (int)(RxSeen - seq);
            }
        }
    }

    public static class Proto
    {
        // 全部别名到 ProtoGen（spec/protocol.json -> Generated/YjProtoGen.cs）。
        public const int PROTO_VERSION = ProtoGen.PROTOCOL_VERSION;
        // v3 = v2 的 HELLO 尾部再接 16 字节 host_uid。
        //
        // 为什么单开版本号而不是把 v2 的 HELLO 加长：旧载荷已经在目标机上
        // 跑着了，服务端按固定长度读，改长度会让它们整条连接错位。
        // 版本号写在 HELLO 第 3 字节，服务端按长度分流，新旧两代可以同时在线。
        //
        // host_uid 必须进 HELLO 而不是留在 REGISTER 里：TCP 的会话复用
        // 决策发生在握手之后、REGISTER 之前。同一个 NAT 后面的两台机器
        // IP 完全相同，只靠 IP 分不开，第二条连接会把第一台的通道顶掉。
        public const int PROTO_VERSION_HOST = ProtoGen.PROTOCOL_VERSION_HOST;
        public const int PROTO_VERSION_SUITE = ProtoGen.PROTOCOL_VERSION_SUITE;
        public const int CRYPTO_SUITE_STANDARD = ProtoGen.CRYPTO_SUITE_STANDARD;
        public const int HELLO_LEN = ProtoGen.HELLO_LEN_V2;       // v2
        public const int HELLO_LEN_V3 = ProtoGen.HELLO_LEN_V3;    // v3 = 67 + 16
        public const int HELLO_LEN_V4 = ProtoGen.HELLO_LEN_V4;
        public const int ACK_LEN = ProtoGen.ACK_LEN;
        public const int ACK_LEN_V4 = ProtoGen.ACK_LEN_V4;
        static readonly byte[] MAGIC = ProtoGen.MAGIC;
        static readonly byte[] INFO = ProtoGen.HKDF_INFO;

        public const int MSG_REGISTER = ProtoGen.MSG_REGISTER,
                           MSG_REGISTER_ACK = ProtoGen.MSG_REGISTER_ACK,
                           MSG_POLL = ProtoGen.MSG_POLL, MSG_TASK = ProtoGen.MSG_TASK,
                           MSG_RESULT = ProtoGen.MSG_RESULT, MSG_PING = ProtoGen.MSG_PING,
                           MSG_PONG = ProtoGen.MSG_PONG, MSG_STREAM = ProtoGen.MSG_STREAM,
                           MSG_ERROR = ProtoGen.MSG_ERROR,
                           MSG_CONTROL = ProtoGen.MSG_CONTROL, MSG_RELAY = ProtoGen.MSG_RELAY,
                           MSG_EVENT = ProtoGen.MSG_EVENT;

        public static byte[] DerivePsk(byte[] serverPub, byte[] buildToken)
        {
            return Crypt.HkdfSha256(buildToken, serverPub, ProtoGen.PSK_INFO, ProtoGen.KEY_LEN);
        }

        public static string SessionIdFor(byte[] buildId)
        {
            byte[] h = Crypt.Sha256(Crypt.Cat(ProtoGen.SID_PREFIX, buildId));
            var sb = new StringBuilder(16);
            for (int i = 0; i < 8; i++) sb.Append(h[i].ToString("x2"));
            return sb.ToString();
        }

        /// <summary>与 protocol.session_id_for_host 对齐的 v3 会话 ID（HTTP 轮询头）。</summary>
        public static string SessionIdForHost(byte[] buildId, byte[] hostUid)
        {
            if (hostUid == null || hostUid.Length == 0) return SessionIdFor(buildId);
            byte[] h = Crypt.Sha256(Crypt.Cat(ProtoGen.SID3_PREFIX, buildId, hostUid));
            var sb = new StringBuilder(16);
            for (int i = 0; i < 8; i++) sb.Append(h[i].ToString("x2"));
            return sb.ToString();
        }

        public static byte[] Envelope(int msgType, object body, long taskId)
        {
            var d = new Dictionary<string, object>();
            d["t"] = (long)msgType;
            d["id"] = taskId;
            d["b"] = body ?? new Dictionary<string, object>();
            return Codec.Pack(d);
        }

        public static Dictionary<string, object> ParseEnvelope(byte[] payload)
        {
            object o;
            try { o = Codec.Unpack(payload); }
            catch (Exception ex) { throw new ProtocolException("信封解析失败: " + ex.Message); }
            var d = o as Dictionary<string, object>;
            if (d == null || !d.ContainsKey("t")) throw new ProtocolException("信封结构非法");
            if (!d.ContainsKey("id")) d["id"] = 0L;
            if (!d.ContainsKey("b")) d["b"] = new Dictionary<string, object>();
            return d;
        }

        /// <summary>客户端握手第一步。返回 (hello, cPriv, cNonce, cPub)。</summary>
        public static object[] ClientHello(byte[] serverPub, byte[] buildId)
        {
            return ClientHello(serverPub, buildId, null);
        }

        /// <summary>
        /// 客户端握手第一步，带主机指纹。返回 (hello, cPriv, cNonce, cPub)。
        ///
        /// hostUid 传 16 字节就走 v3 协议（HELLO 83 字节），传 null 就走
        /// v2（67 字节）。两条分支都保留是给调试用的：服务端还没升级时
        /// 可以强制走 v2 确认问题出在哪个环节。
        /// </summary>
        public static object[] ClientHello(byte[] serverPub, byte[] buildId, byte[] hostUid)
        {
            byte[] cPriv = Crypt.Rand(32);
            byte[] cPub = Crypt.X25519Base(cPriv);
            byte[] cNonce = Crypt.Rand(16);
            bool withHost = hostUid != null && hostUid.Length == 16;
            int ver = withHost ? PROTO_VERSION_HOST : PROTO_VERSION;
            byte[] pkt = new byte[withHost ? HELLO_LEN_V3 : HELLO_LEN];
            pkt[0] = MAGIC[0]; pkt[1] = MAGIC[1];
            pkt[2] = (byte)ver;
            Buffer.BlockCopy(cPub, 0, pkt, 3, 32);
            Buffer.BlockCopy(cNonce, 0, pkt, 35, 16);
            Buffer.BlockCopy(buildId, 0, pkt, 51, 16);
            if (withHost) Buffer.BlockCopy(hostUid, 0, pkt, 67, 16);
            return new object[] { pkt, cPriv, cNonce, cPub };
        }

        /// <summary>客户端握手第二步：校验服务端 proof 并派生会话密钥。</summary>
        public static SecureChannel ClientFinish(byte[] serverPub, byte[] cPriv, byte[] cNonce,
                                                 byte[] cPub, byte[] ack, byte[] psk)
        {
            return ClientFinish(serverPub, cPriv, cNonce, cPub, ack, psk, PROTO_VERSION);
        }

        /// <summary>
        /// 客户端握手第二步，显式指定协商到的版本。
        ///
        /// ver 必须是 HELLO 里发出去的那个值。ACK 的 ver 是回显，transcript
        /// 里也带着它，两边不一致说明服务端按另一个版本解析了 HELLO —— 那
        /// 时同一段字节在两边含义不同，继续算出来的密钥必然对不上，早失败
        /// 早重连比带着错位状态跑下去好。
        /// </summary>
        public static SecureChannel ClientFinish(byte[] serverPub, byte[] cPriv, byte[] cNonce,
                                                 byte[] cPub, byte[] ack, byte[] psk, int ver)
        {
            if (ack == null || ack.Length != ACK_LEN || ack[0] != MAGIC[0] || ack[1] != MAGIC[1])
                throw new ProtocolException("握手应答格式错误");
            if (ack[2] != ver)
                throw new ProtocolException("协议版本不匹配: 发 " + ver + " 回 " + ack[2]);

            byte[] sPub = new byte[32]; Buffer.BlockCopy(ack, 3, sPub, 0, 32);
            byte[] sNonce = new byte[16]; Buffer.BlockCopy(ack, 35, sNonce, 0, 16);
            byte[] proof = new byte[32]; Buffer.BlockCopy(ack, 51, proof, 0, 32);

            byte[] transcript = Crypt.Cat(MAGIC, new byte[] { (byte)ver },
                                          cPub, cNonce, sPub, sNonce);
            if (!Crypt.Eq(Crypt.HmacSha256(psk, transcript), proof))
                throw new ProtocolException("服务端身份校验失败");

            byte[] e1 = Crypt.X25519(cPriv, sPub);        // 临时-临时
            byte[] e2 = Crypt.X25519(cPriv, serverPub);   // 临时-服务端静态
            return FinishDerive(e1, e2, cNonce, sNonce, psk, false);
        }

        public static int AckLenFor(int ver)
        {
            return ver == PROTO_VERSION_SUITE ? ACK_LEN_V4 : ACK_LEN;
        }

        /// <summary>v4 客户端握手第一步，返回 (hello, ephemeral, cNonce, cPub)。</summary>
        public static object[] ClientHelloV4(byte[] serverP256Pub, byte[] buildId, byte[] hostUid)
        {
            if (serverP256Pub == null || serverP256Pub.Length != ProtoGen.P256_PUB_LEN
                || serverP256Pub[0] != 4)
                throw new ProtocolException("P-256 服务端公钥必须是 65 字节未压缩点");
            if (buildId == null || buildId.Length != ProtoGen.BUILD_ID_LEN)
                throw new ProtocolException("build_id 长度非法");
            if (hostUid == null || hostUid.Length != ProtoGen.HOST_UID_LEN)
                throw new ProtocolException("v4 host_uid 长度非法");
            V4Crypto.P256KeyPair eph = V4Crypto.GenerateP256KeyPair();
            byte[] cNonce = Crypt.Rand(ProtoGen.CLIENT_NONCE_LEN);
            byte[] cPub = (byte[])eph.PublicKey.Clone();
            byte[] pkt = new byte[HELLO_LEN_V4];
            pkt[0] = MAGIC[0]; pkt[1] = MAGIC[1];
            pkt[2] = (byte)PROTO_VERSION_SUITE;
            pkt[3] = (byte)CRYPTO_SUITE_STANDARD;
            Buffer.BlockCopy(cPub, 0, pkt, 4, 65);
            Buffer.BlockCopy(cNonce, 0, pkt, 69, 16);
            Buffer.BlockCopy(buildId, 0, pkt, 85, 16);
            Buffer.BlockCopy(hostUid, 0, pkt, 101, 16);
            return new object[] { pkt, eph, cNonce, cPub };
        }

        /// <summary>v4 客户端握手第二步：校验 proof 并派生 AES-GCM 通道。</summary>
        public static SecureChannel ClientFinishV4(byte[] serverP256Pub, V4Crypto.P256KeyPair eph,
                                                   byte[] cNonce, byte[] cPub, byte[] ack, byte[] psk)
        {
            try
            {
                if (ack == null || ack.Length != ACK_LEN_V4 || ack[0] != MAGIC[0] || ack[1] != MAGIC[1])
                    throw new ProtocolException("v4 握手应答格式错误");
                if (ack[2] != PROTO_VERSION_SUITE || ack[3] != CRYPTO_SUITE_STANDARD)
                    throw new ProtocolException("v4 握手应答版本或套件不匹配");
                byte[] sPub = new byte[65]; Buffer.BlockCopy(ack, 4, sPub, 0, 65);
                byte[] sNonce = new byte[16]; Buffer.BlockCopy(ack, 69, sNonce, 0, 16);
                byte[] proof = new byte[32]; Buffer.BlockCopy(ack, 85, proof, 0, 32);
                byte[] transcript = Crypt.Cat(MAGIC, new byte[] { (byte)PROTO_VERSION_SUITE,
                    (byte)CRYPTO_SUITE_STANDARD }, cPub, cNonce, sPub, sNonce);
                if (!Crypt.Eq(Crypt.HmacSha256(psk, transcript), proof))
                    throw new ProtocolException("服务端身份校验失败");
                byte[] e1 = eph.Derive(sPub);
                byte[] e2 = eph.Derive(serverP256Pub);
                return V4Crypto.DeriveChannel(e1, e2, cNonce, sNonce, psk, false);
            }
            finally
            {
                if (eph != null) eph.Dispose();
            }
        }

        // psk 必须进 KDF。build_id 在 HELLO 里是明文，抓到一次 HELLO 就拿到
        // build_id 与客户端临时公钥；而 e1 用的服务端临时公钥、e2 用的服务端
        // 静态公钥都是公开信息。若 ikm 只有 e1‖e2，任何人都能算出同款密钥
        // 材料并冒充植入体，服务端只校验 build_id 是否登记过。拌入 psk 后，
        // 没有 build_token 就算不出会话密钥。
        static SecureChannel FinishDerive(byte[] e1, byte[] e2, byte[] peerNonce,
                                          byte[] myNonce, byte[] psk, bool isServer)
        {
            byte[] ikm = Crypt.Cat(e1, e2, psk);
            byte[] salt = Crypt.Sha256(Crypt.Cat(peerNonce, myNonce));
            byte[] okm = Crypt.HkdfSha256(ikm, salt, INFO, 72);
            byte[] k1 = new byte[32]; Buffer.BlockCopy(okm, 0, k1, 0, 32);
            byte[] k2 = new byte[32]; Buffer.BlockCopy(okm, 32, k2, 0, 32);
            byte[] iv1 = new byte[4]; Buffer.BlockCopy(okm, 64, iv1, 0, 4);
            byte[] iv2 = new byte[4]; Buffer.BlockCopy(okm, 68, iv2, 0, 4);
            var ch = new SecureChannel();
            if (isServer) { ch.TxKey = k2; ch.RxKey = k1; ch.TxIv = iv2; ch.RxIv = iv1; }
            else { ch.TxKey = k1; ch.RxKey = k2; ch.TxIv = iv1; ch.RxIv = iv2; }
            ch.IsServer = isServer;
            return ch;
        }
    }

    // ============================================================ 流式解帧 ==
    public class FrameReader
    {
        readonly MemoryStream _buf = new MemoryStream();
        // 已消费到的位置。每次 Feed 只做一次 ToArray，不再「解完立刻
        // 全量回写」。早期实现是每 Feed 一次就把剩余部分整体搬回开头，
        // 32MB 帧按 64KB 分片到达要搬 512 次、累计复制约 8GB，
        // 大文件下载时 CPU 打满、吞吐掉到几 MB/s。
        int _readPos;

        public List<byte[]> Feed(byte[] data)
        {
            _buf.Write(data, 0, data.Length);
            var outl = new List<byte[]>();
            byte[] all = _buf.ToArray();
            int pos = _readPos;
            while (all.Length - pos >= 4)
            {
                int n = (all[pos] << 24) | (all[pos + 1] << 16) | (all[pos + 2] << 8) | all[pos + 3];
                // 长度字段是 int，最高位为 1 时 n 直接是负数。早期只判
                // `n > MAX_FRAME`，负数一路通过，然后 `new byte[n]` 抛
                // OverflowException，而调用方只 catch ProtocolException，
                // 异常穿透读循环，线程退出、植入体静默失联且没有日志。
                if (n < 0) throw new ProtocolException("负长度 " + n);
                if (n > SecureChannel.MAX_FRAME)
                    throw new ProtocolException("声明长度 " + n + " 超过上限");
                if (all.Length - pos - 4 < n) break;
                byte[] one = new byte[n];
                Buffer.BlockCopy(all, pos + 4, one, 0, n);
                outl.Add(one);
                pos += 4 + n;
            }
            _readPos = pos;
            // 只在「已消费部分足够多」时才做一次压缩，摊薄复制成本。
            if (_readPos > 0 && (_readPos >= 1024 * 1024 || _readPos == all.Length))
            {
                int left = all.Length - _readPos;
                _buf.SetLength(0);
                if (left > 0) _buf.Write(all, _readPos, left);
                _readPos = 0;
            }
            return outl;
        }
    }
}
