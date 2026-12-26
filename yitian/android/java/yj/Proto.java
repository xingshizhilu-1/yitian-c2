package yj;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 协议层：mini-msgpack 编解码 + 信封 + 握手 + 加密封帧。
 * 与 yitian/common/codec.py 和 protocol.py 逐字节等价。
 */
public final class Proto {

    private Proto() {}

    // ------------------------------------------------------------- 常量 --
    // 常量统一来自 spec/protocol.json 生成的 ProtoGen（P1-4 SSOT）。
    public static final int PROTO_VERSION = ProtoGen.PROTOCOL_VERSION;
    // v3 = v2 的 HELLO 尾部追加 16 字节 host_uid（与 protocol.py 一致）。
    // 有 host_uid 就走 v3，拿不到（极老 ROM 的 ANDROID_ID 为空）自动退回 v2。
    public static final int PROTO_VERSION_HOST = ProtoGen.PROTOCOL_VERSION_HOST;
    public static final int HOST_UID_LEN = ProtoGen.HOST_UID_LEN;
    public static final byte[] MAGIC = ProtoGen.MAGIC;
    public static final int MAX_FRAME = ProtoGen.MAX_FRAME;
    // 显式 UTF-8：中文 Windows / 部分国产 ROM 的默认编码不是 UTF-8，
    // 用 getBytes() 会让 HKDF 的 info 参数与服务端不一致，派生出的密钥全错。
    public static final byte[] INFO = ProtoGen.HKDF_INFO;
    static final byte[] INFO_PSK = ProtoGen.PSK_INFO;
    static final byte[] INFO_SID = ProtoGen.SID_PREFIX;
    static final byte[] INFO_SID3 = ProtoGen.SID3_PREFIX;

    static byte[] utf8(String s) {
        try {
            return s.getBytes("UTF-8");
        } catch (Exception e) {
            throw new CodecException("UTF-8 编码失败");
        }
    }

    public static final int MSG_REGISTER = ProtoGen.MSG_REGISTER;
    public static final int MSG_REGISTER_ACK = ProtoGen.MSG_REGISTER_ACK;
    public static final int MSG_POLL = ProtoGen.MSG_POLL;
    public static final int MSG_TASK = ProtoGen.MSG_TASK;
    public static final int MSG_RESULT = ProtoGen.MSG_RESULT;
    public static final int MSG_PING = ProtoGen.MSG_PING;
    public static final int MSG_PONG = ProtoGen.MSG_PONG;
    public static final int MSG_STREAM = ProtoGen.MSG_STREAM;
    public static final int MSG_ERROR = ProtoGen.MSG_ERROR;
    public static final int MSG_CONTROL = ProtoGen.MSG_CONTROL;
    public static final int MSG_EVENT = ProtoGen.MSG_EVENT;
    public static final int MSG_RELAY = ProtoGen.MSG_RELAY;

    public static final int HELLO_LEN = ProtoGen.HELLO_LEN_V2;
    public static final int HELLO_LEN_V3 = ProtoGen.HELLO_LEN_V3;
    public static final int ACK_LEN = ProtoGen.ACK_LEN;
    public static final int PROTO_VERSION_SUITE = ProtoGen.PROTOCOL_VERSION_SUITE;
    public static final int CRYPTO_SUITE_STANDARD = ProtoGen.CRYPTO_SUITE_STANDARD;
    public static final int HELLO_LEN_V4 = ProtoGen.HELLO_LEN_V4;
    public static final int ACK_LEN_V4 = ProtoGen.ACK_LEN_V4;
    public static final int P256_PUB_LEN = ProtoGen.P256_PUB_LEN;

    // ---------------------------------------------------------- 编解码 --
    static void wv(ByteArrayOutputStream out, long n) {
        while (true) {
            int b = (int) (n & 0x7F);
            n >>>= 7;
            if (n != 0) {
                out.write(b | 0x80);
            } else {
                out.write(b);
                return;
            }
        }
    }

    static final class Reader {
        final byte[] buf;
        int i;

        Reader(byte[] b) { buf = b; i = 0; }

        long rv() {
            int shift = 0;
            long val = 0;
            while (true) {
                if (i >= buf.length) throw new CodecException("varint 截断");
                int b = buf[i++] & 0xFF;
                val |= ((long) (b & 0x7F)) << shift;
                if ((b & 0x80) == 0) return val;
                shift += 7;
                if (shift > 70) throw new CodecException("varint 溢出");
            }
        }
    }

    @SuppressWarnings("unchecked")
    static void pack(Object obj, ByteArrayOutputStream out) {
        if (obj == null) {
            out.write(0x00);
        } else if (obj instanceof Boolean) {
            out.write(((Boolean) obj) ? 0x02 : 0x01);
        } else if (obj instanceof Integer || obj instanceof Long) {
            long v = ((Number) obj).longValue();
            if (v >= 0) {
                out.write(0x09);
                wv(out, v);
            } else {
                out.write(0x03);
                wv(out, ((-v) << 1) - 1);
            }
        } else if (obj instanceof Double || obj instanceof Float) {
            out.write(0x04);
            long bits = Double.doubleToLongBits(((Number) obj).doubleValue());
            for (int k = 0; k < 8; k++) out.write((int) (bits >>> (8 * k)) & 0xFF);
        } else if (obj instanceof String) {
            byte[] raw;
            try {
                raw = ((String) obj).getBytes("UTF-8");
            } catch (Exception e) {
                throw new CodecException("UTF-8 编码失败");
            }
            out.write(0x05);
            wv(out, raw.length);
            out.write(raw, 0, raw.length);
        } else if (obj instanceof byte[]) {
            byte[] raw = (byte[]) obj;
            out.write(0x06);
            wv(out, raw.length);
            out.write(raw, 0, raw.length);
        } else if (obj instanceof List) {
            List<Object> arr = (List<Object>) obj;
            out.write(0x07);
            wv(out, arr.size());
            for (Object it : arr) pack(it, out);
        } else if (obj instanceof Map) {
            Map<Object, Object> m = (Map<Object, Object>) obj;
            out.write(0x08);
            wv(out, m.size());
            for (Map.Entry<Object, Object> e : m.entrySet()) {
                pack(e.getKey(), out);
                pack(e.getValue(), out);
            }
        } else {
            throw new CodecException("不支持的类型: " + obj.getClass());
        }
    }

    static Object unpack(Reader r) {
        if (r.i >= r.buf.length) throw new CodecException("缓冲区截断");
        int tag = r.buf[r.i++] & 0xFF;
        switch (tag) {
            case 0x00: return null;
            case 0x01: return Boolean.FALSE;
            case 0x02: return Boolean.TRUE;
            case 0x03: {
                long n = r.rv();
                return -((n + 1) >> 1);
            }
            case 0x09: return r.rv();
            case 0x04: {
                if (r.i + 8 > r.buf.length) throw new CodecException("float 截断");
                long bits = 0;
                for (int k = 0; k < 8; k++) {
                    bits |= ((long) (r.buf[r.i + k] & 0xFF)) << (8 * k);
                }
                r.i += 8;
                return Double.longBitsToDouble(bits);
            }
            case 0x05:
            case 0x06: {
                long n = r.rv();
                if (r.i + n > r.buf.length) throw new CodecException("blob 截断");
                byte[] raw = new byte[(int) n];
                System.arraycopy(r.buf, r.i, raw, 0, (int) n);
                r.i += (int) n;
                if (tag == 0x05) {
                    try {
                        return new String(raw, "UTF-8");
                    } catch (Exception e) {
                        throw new CodecException("UTF-8 解码失败");
                    }
                }
                return raw;
            }
            case 0x07: {
                long n = r.rv();
                List<Object> arr = new ArrayList<Object>();
                for (long k = 0; k < n; k++) arr.add(unpack(r));
                return arr;
            }
            case 0x08: {
                long n = r.rv();
                Map<Object, Object> m = new LinkedHashMap<Object, Object>();
                for (long k = 0; k < n; k++) {
                    Object key = unpack(r);
                    Object val = unpack(r);
                    m.put(key, val);
                }
                return m;
            }
            default:
                throw new CodecException("未知标签 0x" + Integer.toHexString(tag));
        }
    }

    public static byte[] packObj(Object obj) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        pack(obj, out);
        return out.toByteArray();
    }

    public static Object unpackObj(byte[] buf) {
        Reader r = new Reader(buf);
        Object v = unpack(r);
        if (r.i != buf.length) {
            throw new CodecException("尾部残留 " + (buf.length - r.i) + " 字节");
        }
        return v;
    }

    public static class CodecException extends RuntimeException {
        public CodecException(String m) { super(m); }
    }

    // ------------------------------------------------------------- 信封 --
    public static byte[] envelope(int type, Object body, long taskId) {
        Map<Object, Object> env = new LinkedHashMap<Object, Object>();
        env.put("t", type);
        env.put("id", taskId);
        env.put("b", body == null ? new LinkedHashMap<Object, Object>() : body);
        return packObj(env);
    }

    @SuppressWarnings("unchecked")
    public static Map<Object, Object> parseEnvelope(byte[] payload) {
        Object v = unpackObj(payload);
        if (!(v instanceof Map)) throw new CodecException("信封结构非法");
        Map<Object, Object> env = (Map<Object, Object>) v;
        if (!env.containsKey("t")) throw new CodecException("信封缺少 t");
        if (!env.containsKey("id")) env.put("id", 0L);
        if (!env.containsKey("b")) env.put("b", new LinkedHashMap<Object, Object>());
        return env;
    }

    // ------------------------------------------------------------- 分帧 --
    public static byte[] frame(byte[] payload) {
        if (payload.length > MAX_FRAME) throw new CodecException("帧过大");
        byte[] out = new byte[4 + payload.length];
        out[0] = (byte) (payload.length >>> 24);
        out[1] = (byte) (payload.length >>> 16);
        out[2] = (byte) (payload.length >>> 8);
        out[3] = (byte) payload.length;
        System.arraycopy(payload, 0, out, 4, payload.length);
        return out;
    }

    /** 流式解帧器：HTTP 响应体是完整帧，TCP 需要缓冲拼接。 */
    public static final class FrameReader {
        ByteArrayOutputStream buf = new ByteArrayOutputStream();

        public List<byte[]> feed(byte[] data) {
            buf.write(data, 0, data.length);
            byte[] all = buf.toByteArray();
            List<byte[]> out = new ArrayList<byte[]>();
            int off = 0;
            while (all.length - off >= 4) {
                long n = ((long) (all[off] & 0xFF) << 24)
                        | ((long) (all[off + 1] & 0xFF) << 16)
                        | ((long) (all[off + 2] & 0xFF) << 8)
                        | ((long) (all[off + 3] & 0xFF));
                if (n > MAX_FRAME) throw new CodecException("声明长度超限");
                if (all.length - off - 4 < n) break;
                byte[] one = new byte[(int) n];
                System.arraycopy(all, off + 4, one, 0, (int) n);
                out.add(one);
                off += 4 + (int) n;
            }
            buf.reset();
            if (off < all.length) buf.write(all, off, all.length - off);
            return out;
        }
    }

    // ----------------------------------------------------------- 会话通道 --
    public static final class Channel {
        final byte[] txKey, rxKey, txIv, rxIv;
        long txSeq = 0, rxSeq = 0, rxSeen = 0, rxWindow = 0;
        final boolean isServer;
        final int version;
        final int suite;

        public Channel(byte[] txKey, byte[] rxKey, byte[] txIv, byte[] rxIv, boolean isServer) {
            this(txKey, rxKey, txIv, rxIv, isServer, 0, 0);
        }

        public Channel(byte[] txKey, byte[] rxKey, byte[] txIv, byte[] rxIv, boolean isServer,
                       int version, int suite) {
            this.txKey = txKey;
            this.rxKey = rxKey;
            this.txIv = txIv;
            this.rxIv = rxIv;
            this.isServer = isServer;
            this.version = version;
            this.suite = suite;
        }

        byte[] nonce(byte[] iv, long seq) {
            byte[] n = new byte[12];
            System.arraycopy(iv, 0, n, 0, 4);
            for (int i = 0; i < 8; i++) n[4 + i] = (byte) (seq >>> (8 * (7 - i)));
            return n;
        }

        byte[] aad(boolean tx) {
            boolean useServer = tx ? isServer : !isServer;
            byte dir = (byte) (useServer ? 'S' : 'C');
            if (suite == CRYPTO_SUITE_STANDARD && version == PROTO_VERSION_SUITE) {
                byte[] r4 = new byte[5];
                r4[0] = MAGIC[0]; r4[1] = MAGIC[1]; r4[2] = dir;
                r4[3] = (byte) PROTO_VERSION_SUITE; r4[4] = (byte) CRYPTO_SUITE_STANDARD;
                return r4;
            }
            byte[] r = new byte[3];
            r[0] = MAGIC[0]; r[1] = MAGIC[1]; r[2] = dir;
            return r;
        }

        public synchronized byte[] seal(byte[] payload) {
            byte[] ct;
            if (version == PROTO_VERSION_SUITE) {
                if (payload.length + 16 > MAX_FRAME) throw new CodecException("帧过大");
                ct = CryptoV4.aesGcmSeal(txKey, nonce(txIv, txSeq), payload, aad(true));
            } else {
                ct = Crypto.aeadSeal(txKey, nonce(txIv, txSeq), payload, aad(true));
            }
            txSeq++;
            return frame(ct);
        }

        public synchronized byte[] open(byte[] sealed) {
            if (sealed.length < 16) throw new CodecException("密文过短");
            byte[] ad = aad(false);
            try {
                byte[] pt = openWith(rxKey, nonce(rxIv, rxSeq), sealed, ad);
                advance(rxSeq);
                return pt;
            } catch (Crypto.AeadException e) {
                // 乱序容忍
            } catch (RuntimeException e) {
                if (!(e.getCause() instanceof Crypto.AeadException)) throw e;
            }
            int win = (version == PROTO_VERSION_SUITE) ? 16 : 64;
            for (int back = 1; back <= win; back++) {
                long cand = rxSeq - back;
                if (cand < 0) break;
                if (alreadySeen(cand)) continue;
                try {
                    byte[] pt = openWith(rxKey, nonce(rxIv, cand), sealed, ad);
                    markSeen(cand);
                    return pt;
                } catch (Crypto.AeadException e) {
                    // 继续试
                } catch (RuntimeException e) {
                    if (!(e.getCause() instanceof Crypto.AeadException)) throw e;
                }
            }
            throw new CodecException("解密失败：密钥不匹配或重放");
        }

        byte[] openWith(byte[] key, byte[] nonce, byte[] sealed, byte[] ad) {
            if (version == PROTO_VERSION_SUITE) return CryptoV4.aesGcmOpen(key, nonce, sealed, ad);
            return Crypto.aeadOpen(key, nonce, sealed, ad);
        }

        boolean alreadySeen(long seq) {
            if (seq > rxSeen) return false;
            if (rxSeen - seq >= 64) return true;
            return (rxWindow & (1L << (rxSeen - seq))) != 0;
        }

        void markSeen(long seq) {
            if (seq > rxSeen) {
                long shift = seq - rxSeen;
                rxWindow = ((rxWindow << shift) | 1L);
                rxSeen = seq;
            } else {
                rxWindow |= (1L << (rxSeen - seq));
            }
        }

        void advance(long seq) {
            markSeen(seq);
            rxSeq = seq + 1;
        }
    }

    // ------------------------------------------------------------- 握手 --
    public static final class Hello {
        public byte[] packet;
        public byte[] ephPriv;
        public byte[] nonce;
        public byte[] ephPub;
        public int ver;
    }

    public static Hello clientHello(byte[] serverPub, byte[] buildId) {
        return clientHello(serverPub, buildId, null);
    }

    public static Hello clientHello(byte[] serverPub, byte[] buildId, byte[] hostUid) {
        Hello h = new Hello();
        boolean withHost = hostUid != null && hostUid.length == HOST_UID_LEN;
        h.ver = withHost ? PROTO_VERSION_HOST : PROTO_VERSION;
        h.ephPriv = Crypto.rand(32);
        h.ephPub = Crypto.x25519Base(h.ephPriv);
        h.nonce = Crypto.rand(16);
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(MAGIC, 0, 2);
        out.write(h.ver);
        out.write(h.ephPub, 0, 32);
        out.write(h.nonce, 0, 16);
        out.write(buildId, 0, 16);
        if (withHost) out.write(hostUid, 0, HOST_UID_LEN);
        h.packet = out.toByteArray();
        return h;
    }

    public static Channel clientFinish(byte[] serverPub, Hello h, byte[] ack, byte[] psk) {
        if (ack.length != ACK_LEN || ack[0] != MAGIC[0] || ack[1] != MAGIC[1]) {
            throw new CodecException("握手应答格式错误");
        }
        // ACK 回显 HELLO 的版本号，transcript 也必须用同一个版本拼。
        // 写死 v2 会让 v3 载荷验签失败（表现和「PSK 不对」一模一样）。
        if ((ack[2] & 0xFF) != h.ver) throw new CodecException("协议版本不匹配");
        byte[] sPub = Crypto.slice(ack, 3, 35);
        byte[] sNonce = Crypto.slice(ack, 35, 51);
        byte[] proof = Crypto.slice(ack, 51, 83);

        ByteArrayOutputStream tr = new ByteArrayOutputStream();
        tr.write(MAGIC, 0, 2);
        tr.write(h.ver);
        tr.write(h.ephPub, 0, 32);
        tr.write(h.nonce, 0, 16);
        tr.write(sPub, 0, 32);
        tr.write(sNonce, 0, 16);
        byte[] expect = Crypto.hmacSha256(psk, tr.toByteArray());
        if (!java.security.MessageDigest.isEqual(expect, proof)) {
            throw new CodecException("服务端身份校验失败");
        }

        byte[] e1 = Crypto.x25519(h.ephPriv, sPub);
        byte[] e2 = Crypto.x25519(h.ephPriv, serverPub);
        return derive(e1, e2, h.nonce, sNonce, psk, false);
    }

    // psk 必须进 KDF（v2 修正）。build_id 在 HELLO 里是明文，抓到一次 HELLO
    // 就拿到 build_id 与客户端临时公钥；而 e1 用的服务端临时公钥、e2 用的
    // 服务端静态公钥都是公开信息。若 ikm 只有 e1‖e2，任何人都能算出同款
    // 密钥材料并冒充植入体 —— 服务端只校验 build_id 是否登记过。
    // 拌入 psk 后，没有 build_token 就算不出会话密钥。
    public static Channel derive(byte[] e1, byte[] e2, byte[] peerNonce, byte[] myNonce,
                                 byte[] psk, boolean isServer) {
        byte[] ikm = Crypto.concat(e1, e2, psk);
        byte[] salt = Crypto.sha256(Crypto.concat(peerNonce, myNonce));
        byte[] okm = Crypto.hkdfSha256(ikm, salt, INFO, 72);
        byte[] k1 = Crypto.slice(okm, 0, 32);
        byte[] k2 = Crypto.slice(okm, 32, 64);
        byte[] iv1 = Crypto.slice(okm, 64, 68);
        byte[] iv2 = Crypto.slice(okm, 68, 72);
        if (isServer) return new Channel(k2, k1, iv2, iv1, true);
        return new Channel(k1, k2, iv1, iv2, false);
    }

    public static int ackLenFor(int ver) {
        return ver == PROTO_VERSION_SUITE ? ACK_LEN_V4 : ACK_LEN;
    }

    public static Hello clientHelloV4(byte[] serverP256Pub, byte[] buildId, byte[] hostUid) {
        if (serverP256Pub == null || serverP256Pub.length != P256_PUB_LEN || serverP256Pub[0] != 4)
            throw new CodecException("P-256 服务端公钥必须是 65 字节未压缩点");
        Hello h = new Hello();
        h.ver = PROTO_VERSION_SUITE;
        java.security.KeyPair kp = CryptoV4.generateKeyPair();
        h.ephPriv = CryptoV4.privateScalar(kp.getPrivate());
        h.ephPub = CryptoV4.publicPoint(kp.getPublic());
        h.nonce = Crypto.rand(16);
        byte[] uid = (hostUid != null && hostUid.length == HOST_UID_LEN) ? hostUid : new byte[HOST_UID_LEN];
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.write(MAGIC, 0, 2);
        out.write(PROTO_VERSION_SUITE);
        out.write(CRYPTO_SUITE_STANDARD);
        out.write(h.ephPub, 0, P256_PUB_LEN);
        out.write(h.nonce, 0, 16);
        out.write(buildId, 0, 16);
        out.write(uid, 0, HOST_UID_LEN);
        h.packet = out.toByteArray();
        return h;
    }

    public static Channel clientFinishV4(byte[] serverP256Pub, Hello h, byte[] ack, byte[] psk) {
        if (ack == null || ack.length != ACK_LEN_V4 || ack[0] != MAGIC[0] || ack[1] != MAGIC[1])
            throw new CodecException("v4 握手应答格式错误");
        if ((ack[2] & 0xFF) != PROTO_VERSION_SUITE || (ack[3] & 0xFF) != CRYPTO_SUITE_STANDARD)
            throw new CodecException("v4 握手应答版本或套件不匹配");
        byte[] sPub = Crypto.slice(ack, 4, 69);
        byte[] sNonce = Crypto.slice(ack, 69, 85);
        byte[] proof = Crypto.slice(ack, 85, 117);
        ByteArrayOutputStream tr = new ByteArrayOutputStream();
        tr.write(MAGIC, 0, 2);
        tr.write(PROTO_VERSION_SUITE);
        tr.write(CRYPTO_SUITE_STANDARD);
        tr.write(h.ephPub, 0, P256_PUB_LEN);
        tr.write(h.nonce, 0, 16);
        tr.write(sPub, 0, P256_PUB_LEN);
        tr.write(sNonce, 0, 16);
        byte[] expect = Crypto.hmacSha256(psk, tr.toByteArray());
        if (!java.security.MessageDigest.isEqual(expect, proof))
            throw new CodecException("服务端身份校验失败");
        byte[] e1 = CryptoV4.ecdh(h.ephPriv, sPub);
        byte[] e2 = CryptoV4.ecdh(h.ephPriv, serverP256Pub);
        return deriveV4(e1, e2, h.nonce, sNonce, psk, false);
    }

    public static Channel deriveV4(byte[] e1, byte[] e2, byte[] cNonce, byte[] sNonce,
                                   byte[] psk, boolean isServer) {
        byte[] ikm = Crypto.concat(e1, e2, psk);
        byte[] salt = Crypto.sha256(Crypto.concat(cNonce, sNonce));
        byte[] okm = Crypto.hkdfSha256(ikm, salt, ProtoGen.HKDF_INFO_V4, 72);
        byte[] k1 = Crypto.slice(okm, 0, 32);
        byte[] k2 = Crypto.slice(okm, 32, 64);
        byte[] iv1 = Crypto.slice(okm, 64, 68);
        byte[] iv2 = Crypto.slice(okm, 68, 72);
        if (isServer) return new Channel(k2, k1, iv2, iv1, true, PROTO_VERSION_SUITE, CRYPTO_SUITE_STANDARD);
        return new Channel(k1, k2, iv1, iv2, false, PROTO_VERSION_SUITE, CRYPTO_SUITE_STANDARD);
    }

    public static byte[] derivePsk(byte[] serverPub, byte[] buildToken) {
            return Crypto.hkdfSha256(buildToken, serverPub, INFO_PSK, ProtoGen.KEY_LEN);
    }

    public static String sessionIdFor(byte[] buildId) {
        byte[] h = Crypto.sha256(Crypto.concat(INFO_SID, buildId));
        return Crypto.hex(h).substring(0, 16);
    }

    /** 有 host_uid（16 字节）走第三档派生，与服务端 session_id_for_host 一致。 */
    public static String sessionIdFor(byte[] buildId, byte[] hostUid) {
        if (hostUid == null || hostUid.length != HOST_UID_LEN) return sessionIdFor(buildId);
        byte[] h = Crypto.sha256(Crypto.concat(INFO_SID3, buildId, hostUid));
        return Crypto.hex(h).substring(0, 16);
    }
}
