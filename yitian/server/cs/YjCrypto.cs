// 倚天剑 C# 植入体：密码学层。
//
// 全部手写：.NET Framework 4.0 自带库里没有 X25519，也没有 ChaCha20。目标机
// 可能只装了 .NET 2.0/3.5/4.0（Win7 自带 3.5，Win10 自带 4.x），因此不能依赖
// System.Security.Cryptography 的新 API（AesGcm 要 .NET Core 3.0+）。唯一可用的
// 原语是 SHA256 / HMACSHA256 / RNGCryptoServiceProvider，其余全部在此文件内
// 实现，且必须与 Python 侧 purecrypto.py 字节级一致。
//
// 一致性对照（yitian/common/purecrypto.py）
//   x25519           RFC 7748 标量乘，Little-Endian 字节序
//   chacha20_block   RFC 8439，state = const(4) | key(8) | counter(1) | nonce(3)
//   poly1305         r 取 key[:16] 并按 0x0ffffffc0ffffffc0ffffffc0fffffff 钳位
//   aead_seal        otk = chacha20_block(key,0,nonce)[:32]，ct 从 counter=1 起
//   hkdf_sha256      RFC 5869，salt 为空时用 32 字节零

using System;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;

namespace Yj
{
    public static class Crypt
    {
        // ---------------------------------------------------------- 工具 --
        static readonly BigInteger P = (BigInteger.One << 255) - 19;
        static readonly BigInteger A24 = 121665;

        /// <summary>Little-Endian 无符号字节 -> BigInteger。
        /// .NET 4.0 的 BigInteger(byte[]) 把末字节当符号位，
        /// 直接传 32 字节随机数有 1/256 概率被解析成负数。末尾补 0x00 规避。</summary>
        public static BigInteger ToBI(byte[] le)
        {
            byte[] t = new byte[le.Length + 1];
            Buffer.BlockCopy(le, 0, t, 0, le.Length);
            return new BigInteger(t);
        }

        /// <summary>BigInteger -> 固定长度 Little-Endian 字节（高位补零）。</summary>
        public static byte[] FromBI(BigInteger v, int len)
        {
            byte[] raw = v.ToByteArray();          // 已含符号位，LE
            byte[] outb = new byte[len];
            int n = Math.Min(raw.Length, len);
            Buffer.BlockCopy(raw, 0, outb, 0, n);
            return outb;
        }

        public static byte[] Rand(int n)
        {
            byte[] b = new byte[n];
            using (var rng = new RNGCryptoServiceProvider())
                rng.GetBytes(b);
            return b;
        }

        public static byte[] Sha256(byte[] data)
        {
            using (var h = SHA256.Create()) return h.ComputeHash(data);
        }

        public static byte[] HmacSha256(byte[] key, byte[] data)
        {
            using (var h = new HMACSHA256(key)) return h.ComputeHash(data);
        }

        public static byte[] Cat(params byte[][] parts)
        {
            int total = 0;
            foreach (var p in parts) if (p != null) total += p.Length;
            byte[] outb = new byte[total];
            int off = 0;
            foreach (var p in parts)
            {
                if (p == null || p.Length == 0) continue;
                Buffer.BlockCopy(p, 0, outb, off, p.Length);
                off += p.Length;
            }
            return outb;
        }

        public static bool Eq(byte[] a, byte[] b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            int diff = 0;
            for (int i = 0; i < a.Length; i++) diff |= a[i] ^ b[i];
            return diff == 0;
        }

        // -------------------------------------------------------- X25519 --
        /// <summary>RFC 7748 X25519 标量乘法（Montgomery ladder）。
        /// 与 Python 版逐行对应，常数时间交换用掩码乘法而非分支。</summary>
        public static byte[] X25519(byte[] k, byte[] u)
        {
            if (k.Length != 32 || u.Length != 32)
                throw new ArgumentException("x25519: 需要 32 字节标量与 32 字节 u 坐标");

            byte[] kb = (byte[])k.Clone();
            kb[0] &= 248;
            kb[31] &= 127;
            kb[31] |= 64;
            BigInteger scalar = ToBI(kb);
            BigInteger x1 = ToBI(u) & ((BigInteger.One << 255) - 1);

            BigInteger x2 = 1, z2 = 0, x3 = x1, z3 = 1;
            int swap = 0;
            for (int t = 254; t >= 0; t--)
            {
                int kt = (int)((scalar >> t) & 1);
                swap ^= kt;
                // cswap
                BigInteger dummy = swap * (x2 - x3);
                x2 -= dummy; x3 += dummy;
                dummy = swap * (z2 - z3);
                z2 -= dummy; z3 += dummy;
                swap = kt;

                BigInteger a = (x2 + z2) % P;
                BigInteger aa = a * a % P;
                BigInteger b = (x2 - z2) % P;
                if (b.Sign < 0) b += P;
                BigInteger bb = b * b % P;
                BigInteger e = (aa - bb) % P;
                if (e.Sign < 0) e += P;
                BigInteger c = (x3 + z3) % P;
                BigInteger d = (x3 - z3) % P;
                if (d.Sign < 0) d += P;
                BigInteger da = d * a % P;
                BigInteger cb = c * b % P;
                x3 = (da + cb) % P;
                x3 = x3 * x3 % P;
                z3 = (da - cb) % P;
                if (z3.Sign < 0) z3 += P;
                z3 = z3 * z3 % P;
                z3 = z3 * x1 % P;
                x2 = aa * bb % P;
                z2 = e * (aa + A24 * e) % P;
            }
            BigInteger dummy2 = swap * (x2 - x3);
            x2 -= dummy2; x3 += dummy2;
            dummy2 = swap * (z2 - z3);
            z2 -= dummy2; z3 += dummy2;

            // 求逆：z2^(P-2) mod P
            BigInteger inv = BigInteger.ModPow(z2, P - 2, P);
            return FromBI(x2 * inv % P, 32);
        }

        public static byte[] X25519Base(byte[] k)
        {
            byte[] u = new byte[32];
            u[0] = 9;
            return X25519(k, u);
        }

        // ------------------------------------------------------- ChaCha20 --
        static uint Rotl(uint v, int c) { return (v << c) | (v >> (32 - c)); }

        static void Qr(uint[] s, int a, int b, int c, int d)
        {
            s[a] += s[b]; s[d] ^= s[a]; s[d] = Rotl(s[d], 16);
            s[c] += s[d]; s[b] ^= s[c]; s[b] = Rotl(s[b], 12);
            s[a] += s[b]; s[d] ^= s[a]; s[d] = Rotl(s[d], 8);
            s[c] += s[d]; s[b] ^= s[c]; s[b] = Rotl(s[b], 7);
        }

        static uint[] Le32(byte[] b, int off, int words)
        {
            uint[] r = new uint[words];
            for (int i = 0; i < words; i++)
                r[i] = (uint)(b[off + i * 4] | (b[off + i * 4 + 1] << 8)
                              | (b[off + i * 4 + 2] << 16) | (b[off + i * 4 + 3] << 24));
            return r;
        }

        static byte[] Be32(uint[] w, int count)
        {
            byte[] o = new byte[count * 4];
            for (int i = 0; i < count; i++)
            {
                o[i * 4] = (byte)(w[i] & 0xFF);
                o[i * 4 + 1] = (byte)((w[i] >> 8) & 0xFF);
                o[i * 4 + 2] = (byte)((w[i] >> 16) & 0xFF);
                o[i * 4 + 3] = (byte)((w[i] >> 24) & 0xFF);
            }
            return o;
        }

        public static byte[] ChaCha20Block(byte[] key, uint counter, byte[] nonce)
        {
            if (key.Length != 32 || nonce.Length != 12)
                throw new ArgumentException("chacha20: key 需 32 字节, nonce 需 12 字节");

            uint[] st = new uint[16];
            uint[] cst = { 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574 };
            for (int i = 0; i < 4; i++) st[i] = cst[i];
            uint[] kw = Le32(key, 0, 8);
            for (int i = 0; i < 8; i++) st[4 + i] = kw[i];
            st[12] = counter;
            uint[] nw = Le32(nonce, 0, 3);
            for (int i = 0; i < 3; i++) st[13 + i] = nw[i];

            uint[] w = (uint[])st.Clone();
            for (int i = 0; i < 10; i++)
            {
                Qr(w, 0, 4, 8, 12); Qr(w, 1, 5, 9, 13);
                Qr(w, 2, 6, 10, 14); Qr(w, 3, 7, 11, 15);
                Qr(w, 0, 5, 10, 15); Qr(w, 1, 6, 11, 12);
                Qr(w, 2, 7, 8, 13); Qr(w, 3, 4, 9, 14);
            }
            for (int i = 0; i < 16; i++) w[i] += st[i];
            return Be32(w, 16);
        }

        public static byte[] ChaCha20Xor(byte[] key, byte[] nonce, byte[] data, uint counter)
        {
            byte[] o = new byte[data.Length];
            for (int off = 0; off < data.Length; off += 64)
            {
                byte[] ks = ChaCha20Block(key, counter, nonce);
                counter = unchecked(counter + 1);
                int n = Math.Min(64, data.Length - off);
                for (int i = 0; i < n; i++) o[off + i] = (byte)(data[off + i] ^ ks[i]);
            }
            return o;
        }

        // ------------------------------------------------------- Poly1305 --
        static readonly BigInteger P1305 = (BigInteger.One << 130) - 5;
        static readonly BigInteger ClampMask =
            BigInteger.Parse("0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF", System.Globalization.NumberStyles.HexNumber);

        public static byte[] Poly1305(byte[] msg, byte[] key)
        {
            if (key.Length != 32) throw new ArgumentException("poly1305: key 需 32 字节");
            byte[] rRaw = new byte[16];
            Buffer.BlockCopy(key, 0, rRaw, 0, 16);
            BigInteger r = ToBI(rRaw) & ClampMask;
            byte[] sRaw = new byte[16];
            Buffer.BlockCopy(key, 16, sRaw, 0, 16);
            BigInteger s = ToBI(sRaw);

            BigInteger acc = 0;
            for (int i = 0; i < msg.Length; i += 16)
            {
                int n = Math.Min(16, msg.Length - i);
                byte[] blk = new byte[n + 1];
                Buffer.BlockCopy(msg, i, blk, 0, n);
                blk[n] = 0x01;
                acc = (acc + ToBI(blk)) * r % P1305;
            }
            BigInteger tag = (acc + s) & ((BigInteger.One << 128) - 1);
            return FromBI(tag, 16);
        }

        static byte[] Pad16(byte[] b)
        {
            int r = b.Length % 16;
            if (r == 0) return new byte[0];
            return new byte[16 - r];
        }

        static byte[] MacData(byte[] aad, byte[] ct)
        {
            byte[] lenA = BitConverterLE((ulong)aad.Length);
            byte[] lenC = BitConverterLE((ulong)ct.Length);
            return Cat(aad, Pad16(aad), ct, Pad16(ct), lenA, lenC);
        }

        static byte[] BitConverterLE(ulong v)
        {
            byte[] b = new byte[8];
            for (int i = 0; i < 8; i++) b[i] = (byte)((v >> (8 * i)) & 0xFF);
            return b;
        }

        // ------------------------------------------------------------ AEAD --
        public static byte[] AeadSeal(byte[] key, byte[] nonce, byte[] pt, byte[] aad)
        {
            byte[] otk = new byte[32];
            Buffer.BlockCopy(ChaCha20Block(key, 0, nonce), 0, otk, 0, 32);
            byte[] ct = ChaCha20Xor(key, nonce, pt, 1);
            byte[] tag = Poly1305(MacData(aad, ct), otk);
            return Cat(ct, tag);
        }

        /// <summary>认证失败返回 null（不抛异常，调用方按「丢弃」处理）。</summary>
        public static byte[] AeadOpen(byte[] key, byte[] nonce, byte[] sealed_, byte[] aad)
        {
            if (sealed_.Length < 16) return null;
            byte[] ct = new byte[sealed_.Length - 16];
            byte[] tag = new byte[16];
            Buffer.BlockCopy(sealed_, 0, ct, 0, ct.Length);
            Buffer.BlockCopy(sealed_, ct.Length, tag, 0, 16);
            byte[] otk = new byte[32];
            Buffer.BlockCopy(ChaCha20Block(key, 0, nonce), 0, otk, 0, 32);
            byte[] expect = Poly1305(MacData(aad, ct), otk);
            if (!Eq(tag, expect)) return null;
            return ChaCha20Xor(key, nonce, ct, 1);
        }

        // ------------------------------------------------------------ HKDF --
        public static byte[] HkdfSha256(byte[] ikm, byte[] salt, byte[] info, int length)
        {
            if (salt == null || salt.Length == 0) salt = new byte[32];
            byte[] prk = HmacSha256(salt, ikm);
            byte[] okm = new byte[0];
            byte[] t = new byte[0];
            int i = 1;
            while (okm.Length < length)
            {
                t = HmacSha256(prk, Cat(t, info, new byte[] { (byte)i }));
                okm = Cat(okm, t);
                i++;
            }
            byte[] outb = new byte[length];
            Buffer.BlockCopy(okm, 0, outb, 0, length);
            return outb;
        }
    }
}
