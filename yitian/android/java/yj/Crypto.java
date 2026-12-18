package yj;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.Arrays;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * 纯 Java 密码学实现，与 yitian/common/purecrypto.py 逐字节等价。
 *
 * 为什么不用 javax.crypto 的 ChaCha20-Poly1305
 *   该算法在 Android 上要 API 28（Android 9）才有。远控植入体必须覆盖
 *   Android 7/8 这类仍在大量使用的旧机（minSdk 21），所以只能自带实现。
 *   好在信令量小，纯实现完全够用；只有文件传输时会慢一些。
 *
 * X25519 为什么用 BigInteger 而不是 5x51 位肢
 *   手写位肢要处理进位与常数时间，容易出错且难验证。BigInteger 版本
 *   慢（单次约 3~8ms），但握手每个会话只做两次，代价可忽略。
 *   正确性优先。
 */
public final class Crypto {

    private Crypto() {}

    // ------------------------------------------------------------ 字节工具 --
    public static byte[] concat(byte[] a, byte[] b) {
        byte[] r = new byte[a.length + b.length];
        System.arraycopy(a, 0, r, 0, a.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        return r;
    }

    /** 三参拼接。会话密钥派生要拼 e1‖e2‖psk，两参版不够用。 */
    public static byte[] concat(byte[] a, byte[] b, byte[] c) {
        byte[] r = new byte[a.length + b.length + c.length];
        System.arraycopy(a, 0, r, 0, a.length);
        System.arraycopy(b, 0, r, a.length, b.length);
        System.arraycopy(c, 0, r, a.length + b.length, c.length);
        return r;
    }

    public static byte[] slice(byte[] src, int from, int to) {
        return Arrays.copyOfRange(src, from, to);
    }

    static BigInteger fromLE(byte[] b) {
        byte[] r = new byte[b.length];
        for (int i = 0; i < b.length; i++) r[i] = b[b.length - 1 - i];
        return new BigInteger(1, r);
    }

    static byte[] toLE(BigInteger v, int len) {
        byte[] be = v.toByteArray();
        byte[] out = new byte[len];
        // BigInteger.toByteArray 是 big-endian 且可能带符号前导 0
        int n = Math.min(be.length, len);
        for (int i = 0; i < n; i++) out[i] = be[be.length - 1 - i];
        return out;
    }

    // -------------------------------------------------------------- X25519 --
    static final BigInteger P25519 =
            BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19));
    static final BigInteger A24 = BigInteger.valueOf(121665);

    /** RFC 7748 X25519 标量乘法。 */
    public static byte[] x25519(byte[] k, byte[] u) {
        if (k.length != 32 || u.length != 32) {
            throw new IllegalArgumentException("x25519 需要 32 字节参数");
        }
        byte[] kb = k.clone();
        kb[0] &= (byte) 248;
        kb[31] &= (byte) 127;
        kb[31] |= (byte) 64;

        BigInteger scalar = fromLE(kb);
        BigInteger x1 = fromLE(u).and(BigInteger.ONE.shiftLeft(255).subtract(BigInteger.ONE));

        BigInteger x2 = BigInteger.ONE, z2 = BigInteger.ZERO;
        BigInteger x3 = x1, z3 = BigInteger.ONE;
        int swap = 0;

        for (int t = 254; t >= 0; t--) {
            int kt = scalar.testBit(t) ? 1 : 0;
            swap ^= kt;
            if (swap != 0) {
                BigInteger tmp = x2; x2 = x3; x3 = tmp;
                tmp = z2; z2 = z3; z3 = tmp;
            }
            swap = kt;

            BigInteger a = x2.add(z2).mod(P25519);
            BigInteger aa = a.multiply(a).mod(P25519);
            BigInteger b = x2.subtract(z2).mod(P25519);
            BigInteger bb = b.multiply(b).mod(P25519);
            BigInteger e = aa.subtract(bb).mod(P25519);
            BigInteger c = x3.add(z3).mod(P25519);
            BigInteger d = x3.subtract(z3).mod(P25519);
            BigInteger da = d.multiply(a).mod(P25519);
            BigInteger cb = c.multiply(b).mod(P25519);

            x3 = da.add(cb).mod(P25519);
            x3 = x3.multiply(x3).mod(P25519);
            z3 = da.subtract(cb).mod(P25519);
            z3 = z3.multiply(z3).mod(P25519);
            z3 = z3.multiply(x1).mod(P25519);

            x2 = aa.multiply(bb).mod(P25519);
            z2 = e.multiply(aa.add(A24.multiply(e))).mod(P25519);
        }
        if (swap != 0) {
            BigInteger tmp = x2; x2 = x3; x3 = tmp;
            tmp = z2; z2 = z3; z3 = tmp;
        }
        BigInteger r = x2.multiply(
                z2.modPow(P25519.subtract(BigInteger.valueOf(2)), P25519)).mod(P25519);
        return toLE(r, 32);
    }

    public static byte[] x25519Base(byte[] k) {
        byte[] base = new byte[32];
        base[0] = 9;
        return x25519(k, base);
    }

    // ------------------------------------------------------------ ChaCha20 --
    static int le32(byte[] b, int off) {
        return (b[off] & 0xFF)
                | ((b[off + 1] & 0xFF) << 8)
                | ((b[off + 2] & 0xFF) << 16)
                | ((b[off + 3] & 0xFF) << 24);
    }

    static void put32(byte[] b, int off, int v) {
        b[off] = (byte) v;
        b[off + 1] = (byte) (v >>> 8);
        b[off + 2] = (byte) (v >>> 16);
        b[off + 3] = (byte) (v >>> 24);
    }

    static void qr(int[] s, int a, int b, int c, int d) {
        s[a] += s[b]; s[d] ^= s[a]; s[d] = (s[d] << 16) | (s[d] >>> 16);
        s[c] += s[d]; s[b] ^= s[c]; s[b] = (s[b] << 12) | (s[b] >>> 20);
        s[a] += s[b]; s[d] ^= s[a]; s[d] = (s[d] << 8) | (s[d] >>> 24);
        s[c] += s[d]; s[b] ^= s[c]; s[b] = (s[b] << 7) | (s[b] >>> 25);
    }

    /** 生成一个 64 字节密钥流块。 */
    static byte[] chachaBlock(byte[] key, int counter, byte[] nonce) {
        if (key.length != 32 || nonce.length != 12) {
            throw new IllegalArgumentException("chacha20 参数长度错误");
        }
        int[] st = new int[16];
        st[0] = 0x61707865; st[1] = 0x3320646e;
        st[2] = 0x79622d32; st[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) st[4 + i] = le32(key, i * 4);
        st[12] = counter;
        st[13] = le32(nonce, 0);
        st[14] = le32(nonce, 4);
        st[15] = le32(nonce, 8);

        int[] w = st.clone();
        for (int i = 0; i < 10; i++) {
            qr(w, 0, 4, 8, 12); qr(w, 1, 5, 9, 13);
            qr(w, 2, 6, 10, 14); qr(w, 3, 7, 11, 15);
            qr(w, 0, 5, 10, 15); qr(w, 1, 6, 11, 12);
            qr(w, 2, 7, 8, 13); qr(w, 3, 4, 9, 14);
        }
        byte[] out = new byte[64];
        for (int i = 0; i < 16; i++) put32(out, i * 4, w[i] + st[i]);
        return out;
    }

    static byte[] chachaXor(byte[] key, byte[] nonce, byte[] data, int counter) {
        byte[] out = new byte[data.length];
        for (int off = 0; off < data.length; off += 64) {
            byte[] ks = chachaBlock(key, counter, nonce);
            counter++;
            int n = Math.min(64, data.length - off);
            for (int i = 0; i < n; i++) out[off + i] = (byte) (data[off + i] ^ ks[i]);
        }
        return out;
    }

    // ------------------------------------------------------------ Poly1305 --
    static final BigInteger P1305 =
            BigInteger.ONE.shiftLeft(130).subtract(BigInteger.valueOf(5));
    static final BigInteger M128 =
            BigInteger.ONE.shiftLeft(128).subtract(BigInteger.ONE);

    public static byte[] poly1305(byte[] msg, byte[] key) {
        if (key.length != 32) throw new IllegalArgumentException("poly1305 key 需 32 字节");
        byte[] rk = Arrays.copyOfRange(key, 0, 16);
        rk[3] &= 15; rk[7] &= 15; rk[11] &= 15; rk[15] &= 15;
        rk[4] &= (byte) 252; rk[8] &= (byte) 252; rk[12] &= (byte) 252;

        BigInteger r = fromLE(rk);
        BigInteger s = fromLE(Arrays.copyOfRange(key, 16, 32));
        BigInteger acc = BigInteger.ZERO;

        for (int i = 0; i < msg.length; i += 16) {
            int n = Math.min(16, msg.length - i);
            byte[] blk = new byte[n + 1];
            System.arraycopy(msg, i, blk, 0, n);
            blk[n] = 1;                      // 追加 0x01 高位
            acc = acc.add(fromLE(blk)).multiply(r).mod(P1305);
        }
        acc = acc.add(s).and(M128);
        return toLE(acc, 16);
    }

    // ---------------------------------------------------------------- AEAD --
    static byte[] pad16(byte[] b) {
        int rem = b.length % 16;
        return rem == 0 ? new byte[0] : new byte[16 - rem];
    }

    static byte[] macData(byte[] aad, byte[] ct) {
        byte[] la = new byte[8];
        byte[] lc = new byte[8];
        long al = aad.length, cl = ct.length;
        for (int i = 0; i < 8; i++) {
            la[i] = (byte) (al >>> (8 * i));
            lc[i] = (byte) (cl >>> (8 * i));
        }
        return concat(concat(concat(concat(aad, pad16(aad)), ct), pad16(ct)),
                      concat(la, lc));
    }

    public static byte[] aeadSeal(byte[] key, byte[] nonce, byte[] pt, byte[] aad) {
        byte[] b0 = chachaBlock(key, 0, nonce);
        byte[] otk = Arrays.copyOfRange(b0, 0, 32);
        byte[] ct = chachaXor(key, nonce, pt, 1);
        byte[] tag = poly1305(macData(aad, ct), otk);
        return concat(ct, tag);
    }

    public static byte[] aeadOpen(byte[] key, byte[] nonce, byte[] sealed, byte[] aad) {
        if (sealed.length < 16) throw new AeadException("密文过短");
        byte[] ct = Arrays.copyOfRange(sealed, 0, sealed.length - 16);
        byte[] tag = Arrays.copyOfRange(sealed, sealed.length - 16, sealed.length);
        byte[] b0 = chachaBlock(key, 0, nonce);
        byte[] otk = Arrays.copyOfRange(b0, 0, 32);
        byte[] expect = poly1305(macData(aad, ct), otk);
        if (!MessageDigest.isEqual(tag, expect)) {
            throw new AeadException("Poly1305 校验失败");
        }
        return chachaXor(key, nonce, ct, 1);
    }

    public static class AeadException extends RuntimeException {
        public AeadException(String m) { super(m); }
    }

    // ------------------------------------------------------------ KDF/hash --
    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    public static byte[] hkdfSha256(byte[] ikm, byte[] salt, byte[] info, int length) {
        if (salt == null || salt.length == 0) salt = new byte[32];
        byte[] prk = hmacSha256(salt, ikm);
        byte[] okm = new byte[0];
        byte[] t = new byte[0];
        int i = 1;
        while (okm.length < length) {
            t = hmacSha256(prk, concat(concat(t, info), new byte[] { (byte) i }));
            okm = concat(okm, t);
            i++;
        }
        return Arrays.copyOf(okm, length);
    }

    public static String hex(byte[] b) {
        StringBuilder sb = new StringBuilder(b.length * 2);
        for (byte x : b) sb.append(String.format("%02x", x & 0xFF));
        return sb.toString();
    }

    public static byte[] unhex(String s) {
        byte[] r = new byte[s.length() / 2];
        for (int i = 0; i < r.length; i++) {
            r[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return r;
    }

    public static byte[] rand(int n) {
        byte[] b = new byte[n];
        new java.security.SecureRandom().nextBytes(b);
        return b;
    }
}
