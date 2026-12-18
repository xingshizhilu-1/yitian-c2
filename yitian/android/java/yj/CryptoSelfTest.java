package yj;

/**
 * 密码学层自检：用固定输入打印全部中间值，供 Python 侧逐字节比对。
 *
 * 这不是单元测试框架，而是「交叉验证器」——协议栈要求 Java 侧与
 * Python 侧产出完全相同的字节，任何一处偏移都会让握手在真实链路上
 * 静默失败（AEAD 认证失败、nonce 错位等），排查成本极高。
 * 所以宁可在这里把每一步都摊开打印。
 */
public final class CryptoSelfTest {

    static void line(String k, byte[] v) {
        System.out.println(k + "=" + Crypto.hex(v));
    }

    public static void main(String[] args) {
        // ---- 固定种子，保证与 Python 侧同输入 ----
        byte[] scalar = Crypto.unhex(
                "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
        byte[] base = new byte[32];
        base[0] = 9;
        line("x25519_base", Crypto.x25519(scalar, base));

        byte[] u = Crypto.unhex(
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        line("x25519_dh", Crypto.x25519(scalar, u));

        // ---- ChaCha20 / Poly1305 / AEAD（RFC 8439 风格固定向量）----
        byte[] key = new byte[32];
        for (int i = 0; i < 32; i++) key[i] = (byte) i;
        byte[] nonce = Crypto.unhex("000000000000004a00000000");
        line("chacha_block0", Crypto.chachaBlock(key, 0, nonce));
        line("chacha_block1", Crypto.chachaBlock(key, 1, nonce));

        // RFC 8439 §2.4.2 的明文（Ladies and Gentlemen of the class of '99...）
        byte[] pt = ("Ladies and Gentlemen of the class of '99: If I could offer you "
                + "only one tip for the future, sunscreen would be it.").getBytes();
        line("chacha_xor114", Crypto.chachaXor(key, nonce, pt, 1));

        byte[] pkey = Crypto.unhex(
                "85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        byte[] pmsg = "Cryptographic Forum Research Group".getBytes();
        line("poly1305", Crypto.poly1305(pmsg, pkey));

        byte[] aad = "yitian-aad".getBytes();
        // 必须显式指定 UTF-8：Java 的 String.getBytes() 用平台默认编码，
        // 在中文 Windows 上是 GBK，与 Python 侧的 UTF-8 不一致，
        // 会导致「密文不同」这种假阳性。
        byte[] body = "hello 倚天剑".getBytes(java.nio.charset.StandardCharsets.UTF_8);
        byte[] sealed = Crypto.aeadSeal(key, nonce, body, aad);
        line("aead_seal", sealed);
        line("aead_open", Crypto.aeadOpen(key, nonce, sealed, aad));

        // ---- HKDF ----
        byte[] ikm = Crypto.unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
        byte[] salt = Crypto.unhex("000102030405060708090a0b0c");
        byte[] info = Crypto.unhex("f0f1f2f3f4f5f6f7f8f9");
        line("hkdf_42", Crypto.hkdfSha256(ikm, salt, info, 42));
        line("hkdf_72", Crypto.hkdfSha256(ikm, salt, info, 72));

        // ---- 完整握手派生（与 protocol._finish_derive 对齐）----
        byte[] e1 = Crypto.sha256("e1".getBytes());
        byte[] e2 = Crypto.sha256("e2".getBytes());
        byte[] cn = Crypto.sha256("client-nonce".getBytes());
        byte[] sn = Crypto.sha256("server-nonce".getBytes());
        byte[] psk = Crypto.sha256("psk".getBytes());
        byte[] ikm2 = Crypto.concat(e1, e2, psk);
        byte[] salt2 = Crypto.sha256(Crypto.concat(cn, sn));
        line("derive_okm", Crypto.hkdfSha256(ikm2, salt2, "yitian-v2-session".getBytes(), 72));
    }
}
