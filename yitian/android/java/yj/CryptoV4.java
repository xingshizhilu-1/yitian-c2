package yj;

import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPrivateKeySpec;
import java.security.spec.ECPublicKeySpec;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * 协议 v4 标准密码套件：P-256 ECDH + AES-256-GCM（JCA 实现）。
 * minSdk 21 上 GCMParameterSpec 与 ECDH 均由平台提供。
 */
public final class CryptoV4 {

    private CryptoV4() {}

    private static ECParameterSpec p256Spec() throws Exception {
        AlgorithmParameters p = AlgorithmParameters.getInstance("EC");
        p.init(new ECGenParameterSpec("secp256r1"));
        return p.getParameterSpec(ECParameterSpec.class);
    }

    public static KeyPair generateKeyPair() {
        try {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(new ECGenParameterSpec("secp256r1"), new SecureRandom());
            return g.generateKeyPair();
        } catch (Exception e) {
            throw new RuntimeException("P-256 密钥生成失败", e);
        }
    }

    private static byte[] fixed32(BigInteger v) {
        byte[] be = v.toByteArray();
        int i = 0;
        while (i < be.length - 1 && be[i] == 0) i++;
        int n = be.length - i;
        if (n > 32) throw new IllegalArgumentException("P-256 标量超过 32 字节");
        byte[] out = new byte[32];
        System.arraycopy(be, i, out, 32 - n, n);
        return out;
    }

    public static byte[] publicPoint(PublicKey pub) {
        if (!(pub instanceof ECPublicKey))
            throw new IllegalArgumentException("不是 EC 公钥");
        ECPoint w = ((ECPublicKey) pub).getW();
        if (w == null || w.getAffineX() == null || w.getAffineY() == null)
            throw new IllegalArgumentException("EC 公钥点非法");
        byte[] out = new byte[65];
        out[0] = 4;
        System.arraycopy(fixed32(w.getAffineX()), 0, out, 1, 32);
        System.arraycopy(fixed32(w.getAffineY()), 0, out, 33, 32);
        return out;
    }

    public static byte[] privateScalar(PrivateKey priv) {
        if (!(priv instanceof ECPrivateKey))
            throw new IllegalArgumentException("不是 EC 私钥");
        return fixed32(((ECPrivateKey) priv).getS());
    }

    public static PublicKey publicFromPoint(byte[] point) {
        if (point == null || point.length != 65 || point[0] != 4)
            throw new IllegalArgumentException("P-256 公钥必须是 65 字节未压缩点");
        try {
            BigInteger x = new BigInteger(1, Arrays.copyOfRange(point, 1, 33));
            BigInteger y = new BigInteger(1, Arrays.copyOfRange(point, 33, 65));
            return KeyFactory.getInstance("EC").generatePublic(
                    new ECPublicKeySpec(new ECPoint(x, y), p256Spec()));
        } catch (Exception e) {
            throw new IllegalArgumentException("P-256 公钥非法", e);
        }
    }

    public static PrivateKey privateFromScalar(byte[] scalar) {
        if (scalar == null || scalar.length != 32)
            throw new IllegalArgumentException("P-256 私钥必须是 32 字节标量");
        try {
            return KeyFactory.getInstance("EC").generatePrivate(
                    new ECPrivateKeySpec(new BigInteger(1, scalar), p256Spec()));
        } catch (Exception e) {
            throw new IllegalArgumentException("P-256 私钥非法", e);
        }
    }

    public static byte[] ecdh(byte[] privScalar, byte[] peerPoint) {
        try {
            KeyAgreement ka = KeyAgreement.getInstance("ECDH");
            ka.init(privateFromScalar(privScalar));
            ka.doPhase(publicFromPoint(peerPoint), true);
            return fixed32(new BigInteger(1, ka.generateSecret()));
        } catch (Exception e) {
            throw new IllegalArgumentException("P-256 ECDH 失败", e);
        }
    }

    public static byte[] aesGcmSeal(byte[] key, byte[] nonce, byte[] pt, byte[] aad) {
        if (key == null || key.length != 32 || nonce == null || nonce.length != 12)
            throw new IllegalArgumentException("AES-256-GCM 参数长度非法");
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, nonce));
            if (aad != null && aad.length > 0) c.updateAAD(aad);
            return c.doFinal(pt == null ? new byte[0] : pt);
        } catch (Exception e) {
            throw new RuntimeException("AES-GCM 加密失败", e);
        }
    }

    public static byte[] aesGcmOpen(byte[] key, byte[] nonce, byte[] sealed, byte[] aad) {
        if (key == null || key.length != 32 || nonce == null || nonce.length != 12)
            throw new IllegalArgumentException("AES-256-GCM 参数长度非法");
        if (sealed == null || sealed.length < 16)
            throw new Crypto.AeadException("密文过短");
        try {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(128, nonce));
            if (aad != null && aad.length > 0) c.updateAAD(aad);
            return c.doFinal(sealed);
        } catch (javax.crypto.AEADBadTagException e) {
            throw new Crypto.AeadException("AES-GCM 校验失败");
        } catch (Exception e) {
            throw new Crypto.AeadException("AES-GCM 解密失败");
        }
    }
}
