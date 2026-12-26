// 倚天剑 C# 植入体：协议 v4 标准密码套件。
//
// P-256 ECDH 与 AES-256-GCM 通过 Windows CNG（bcrypt.dll）P/Invoke 完成，
// 保持 .NET Framework 4.0 / C# 5 编译链不变。HKDF-SHA256 与 SHA-256 使用
// 已有 Crypt 中的 BCL 实现，输出与 Python cryptography 逐字节一致。

using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Yj
{
    public static class V4Crypto
    {
        const string EcdhAlg = "ECDH_P256";
        const string AesAlg = "AES";
        const string EccPublicBlob = "ECCPUBLICBLOB";
        const string EccPrivateBlob = "ECCPRIVATEBLOB";
        const uint EcdhPublicMagic = 0x314B4345;
        const uint EcdhPrivateMagic = 0x324B4345;
        const uint AuthInfoVersion = 1;

        [StructLayout(LayoutKind.Sequential)]
        struct AuthInfo
        {
            public uint cbSize;
            public uint dwInfoVersion;
            public IntPtr pbNonce;
            public uint cbNonce;
            public IntPtr pbAuthData;
            public uint cbAuthData;
            public IntPtr pbTag;
            public uint cbTag;
            public IntPtr pbMacContext;
            public uint cbMacContext;
            public uint cbAAD;
            public ulong cbData;
            public uint dwFlags;
        }

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        static extern uint BCryptOpenAlgorithmProvider(out IntPtr phAlgorithm,
            string pszAlgId, string pszImplementation, uint dwFlags);

        [DllImport("bcrypt.dll")]
        static extern uint BCryptCloseAlgorithmProvider(IntPtr hAlgorithm, uint dwFlags);

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        static extern uint BCryptGetProperty(IntPtr hObject, string pszProperty,
            byte[] pbOutput, uint cbOutput, out uint pcbResult, uint dwFlags);

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        static extern uint BCryptSetProperty(IntPtr hObject, string pszProperty,
            byte[] pbInput, uint cbInput, uint dwFlags);

        [DllImport("bcrypt.dll")]
        static extern uint BCryptGenerateSymmetricKey(IntPtr hAlgorithm, out IntPtr phKey,
            IntPtr pbKeyObject, uint cbKeyObject, byte[] pbSecret, uint cbSecret, uint dwFlags);

        [DllImport("bcrypt.dll")]
        static extern uint BCryptEncrypt(IntPtr hKey, IntPtr pbInput, uint cbInput,
            ref AuthInfo pPaddingInfo, IntPtr pbIV, uint cbIV,
            IntPtr pbOutput, uint cbOutput, out uint pcbResult, uint dwFlags);

        [DllImport("bcrypt.dll")]
        static extern uint BCryptDecrypt(IntPtr hKey, IntPtr pbInput, uint cbInput,
            ref AuthInfo pPaddingInfo, IntPtr pbIV, uint cbIV,
            IntPtr pbOutput, uint cbOutput, out uint pcbResult, uint dwFlags);

        [DllImport("bcrypt.dll")]
        static extern uint BCryptDestroyKey(IntPtr hKey);

        [DllImport("bcrypt.dll")]
        static extern uint BCryptDestroySecret(IntPtr hSecret);

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        static extern uint BCryptGenerateKeyPair(IntPtr hAlgorithm, out IntPtr phKey,
            uint dwLength, uint dwFlags);

        [DllImport("bcrypt.dll")]
        static extern uint BCryptFinalizeKeyPair(IntPtr hKey, uint dwFlags);

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        static extern uint BCryptExportKey(IntPtr hKey, IntPtr hExportKey, string pszBlobType,
            byte[] pbOutput, uint cbOutput, out uint pcbResult, uint dwFlags);

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        static extern uint BCryptImportKeyPair(IntPtr hAlgorithm, IntPtr hImportKey,
            string pszBlobType, out IntPtr phKey, byte[] pbInput, uint cbInput, uint dwFlags);

        [DllImport("bcrypt.dll")]
        static extern uint BCryptSecretAgreement(IntPtr hPrivKey, IntPtr hPubKey,
            out IntPtr phAgreedSecret, uint dwFlags);

        [DllImport("bcrypt.dll", CharSet = CharSet.Unicode)]
        static extern uint BCryptDeriveKey(IntPtr hSharedSecret, string pwszKDF,
            IntPtr pParameterList, byte[] pbDerivedKey, uint cbDerivedKey,
            out uint pcbResult, uint dwFlags);

        static void Check(uint status, string what)
        {
            if (status != 0)
                throw new CryptographicException(what + " 失败: 0x" + status.ToString("x8"));
        }

        static void PutU32(byte[] buf, int off, uint v)
        {
            buf[off] = (byte)v;
            buf[off + 1] = (byte)(v >> 8);
            buf[off + 2] = (byte)(v >> 16);
            buf[off + 3] = (byte)(v >> 24);
        }

        static uint GetU32(byte[] buf, int off)
        {
            return (uint)(buf[off] | (buf[off + 1] << 8)
                | (buf[off + 2] << 16) | (buf[off + 3] << 24));
        }

        static byte[] PointFromBlob(byte[] blob)
        {
            if (blob == null || blob.Length < 72 || GetU32(blob, 0) != EcdhPublicMagic
                || GetU32(blob, 4) != 32)
                throw new ProtocolException("P-256 公钥 blob 非法");
            byte[] point = new byte[65];
            point[0] = 4;
            Buffer.BlockCopy(blob, 8, point, 1, 64);
            return point;
        }

        static byte[] PublicBlobFromPoint(byte[] point)
        {
            if (point == null || point.Length != 65 || point[0] != 4)
                throw new ProtocolException("P-256 公钥必须是 65 字节未压缩点");
            byte[] blob = new byte[72];
            PutU32(blob, 0, EcdhPublicMagic);
            PutU32(blob, 4, 32);
            Buffer.BlockCopy(point, 1, blob, 8, 64);
            return blob;
        }

        public sealed class P256KeyPair : IDisposable
        {
            IntPtr _alg;
            IntPtr _key;
            public readonly byte[] PublicKey;

            internal P256KeyPair(IntPtr alg, IntPtr key, byte[] publicKey)
            {
                _alg = alg;
                _key = key;
                PublicKey = publicKey;
            }

            public byte[] Derive(byte[] peerPoint)
            {
                if (_key == IntPtr.Zero) throw new ObjectDisposedException("P256KeyPair");
                return EcdhWithKey(_alg, _key, peerPoint);
            }

            public byte[] ExportPrivateBlob()
            {
                if (_key == IntPtr.Zero) throw new ObjectDisposedException("P256KeyPair");
                byte[] buf = new byte[256];
                uint got;
                Check(BCryptExportKey(_key, IntPtr.Zero, EccPrivateBlob, buf, (uint)buf.Length,
                                      out got, 0), "BCryptExportKey(private)");
                byte[] r = new byte[got];
                Buffer.BlockCopy(buf, 0, r, 0, (int)got);
                return r;
            }

            public void Dispose()
            {
                if (_key != IntPtr.Zero) { BCryptDestroyKey(_key); _key = IntPtr.Zero; }
                if (_alg != IntPtr.Zero) { BCryptCloseAlgorithmProvider(_alg, 0); _alg = IntPtr.Zero; }
            }
        }

        static IntPtr OpenEcdh()
        {
            IntPtr alg;
            Check(BCryptOpenAlgorithmProvider(out alg, EcdhAlg, null, 0),
                  "BCryptOpenAlgorithmProvider(ECDH_P256)");
            return alg;
        }

        public static P256KeyPair GenerateP256KeyPair()
        {
            IntPtr alg = OpenEcdh();
            IntPtr key = IntPtr.Zero;
            try
            {
                Check(BCryptGenerateKeyPair(alg, out key, 256, 0), "BCryptGenerateKeyPair");
                Check(BCryptFinalizeKeyPair(key, 0), "BCryptFinalizeKeyPair");
                byte[] buf = new byte[256];
                uint got;
                Check(BCryptExportKey(key, IntPtr.Zero, EccPublicBlob, buf, (uint)buf.Length,
                                      out got, 0), "BCryptExportKey(public)");
                byte[] blob = new byte[got];
                Buffer.BlockCopy(buf, 0, blob, 0, (int)got);
                return new P256KeyPair(alg, key, PointFromBlob(blob));
            }
            catch
            {
                if (key != IntPtr.Zero) BCryptDestroyKey(key);
                BCryptCloseAlgorithmProvider(alg, 0);
                throw;
            }
        }

        public static P256KeyPair ImportP256PrivateBlob(byte[] privateBlob)
        {
            if (privateBlob == null || privateBlob.Length != 104
                || GetU32(privateBlob, 0) != EcdhPrivateMagic || GetU32(privateBlob, 4) != 32)
                throw new ProtocolException("P-256 私钥 blob 非法");
            IntPtr alg = OpenEcdh();
            IntPtr key = IntPtr.Zero;
            try
            {
                Check(BCryptImportKeyPair(alg, IntPtr.Zero, EccPrivateBlob, out key,
                                          privateBlob, (uint)privateBlob.Length, 0),
                      "BCryptImportKeyPair(private)");
                byte[] point = new byte[65];
                point[0] = 4;
                Buffer.BlockCopy(privateBlob, 8, point, 1, 64);
                return new P256KeyPair(alg, key, point);
            }
            catch
            {
                if (key != IntPtr.Zero) BCryptDestroyKey(key);
                BCryptCloseAlgorithmProvider(alg, 0);
                throw;
            }
        }

        public static byte[] PublicFromPrivateBlob(byte[] privateBlob)
        {
            if (privateBlob == null || privateBlob.Length != 104)
                throw new ProtocolException("P-256 私钥 blob 非法");
            byte[] point = new byte[65];
            point[0] = 4;
            Buffer.BlockCopy(privateBlob, 8, point, 1, 64);
            return point;
        }

        static byte[] EcdhWithKey(IntPtr alg, IntPtr privKey, byte[] peerPoint)
        {
            byte[] peerBlob = PublicBlobFromPoint(peerPoint);
            IntPtr peerKey = IntPtr.Zero;
            IntPtr secret = IntPtr.Zero;
            try
            {
                Check(BCryptImportKeyPair(alg, IntPtr.Zero, EccPublicBlob, out peerKey,
                                          peerBlob, (uint)peerBlob.Length, 0),
                      "BCryptImportKeyPair(peer)");
                Check(BCryptSecretAgreement(privKey, peerKey, out secret, 0),
                      "BCryptSecretAgreement");
                byte[] raw = new byte[32];
                uint got;
                // BCRYPT_KDF_RAW_SECRET 在 bcrypt.h 中的字符串是 L"TRUNCATE"。
                Check(BCryptDeriveKey(secret, "TRUNCATE", IntPtr.Zero, raw,
                                      (uint)raw.Length, out got, 0), "BCryptDeriveKey");
                if (got != 32) throw new ProtocolException("P-256 ECDH 输出长度异常: " + got);
                // CNG RAW_SECRET 返回小端字节序，协议与 cryptography 用大端 X 坐标。
                Array.Reverse(raw);
                return raw;
            }
            finally
            {
                if (secret != IntPtr.Zero) BCryptDestroySecret(secret);
                if (peerKey != IntPtr.Zero) BCryptDestroyKey(peerKey);
            }
        }

        public static byte[] P256EcdhWithPrivateBlob(byte[] privateBlob, byte[] peerPoint)
        {
            using (P256KeyPair kp = ImportP256PrivateBlob(privateBlob))
                return kp.Derive(peerPoint);
        }

        static GCHandle Pin(byte[] b, out IntPtr ptr)
        {
            if (b == null || b.Length == 0) { ptr = IntPtr.Zero; return default(GCHandle); }
            GCHandle h = GCHandle.Alloc(b, GCHandleType.Pinned);
            ptr = h.AddrOfPinnedObject();
            return h;
        }

        static void Free(GCHandle h)
        {
            if (h.IsAllocated) h.Free();
        }

        static byte[] AesGcmCore(bool encrypt, byte[] key, byte[] nonce, byte[] input,
                                 byte[] aad, byte[] tag)
        {
            if (key == null || key.Length != 32 || nonce == null || nonce.Length != 12)
                throw new ProtocolException("AES-256-GCM 参数长度非法");
            if (tag == null || tag.Length != 16) throw new ProtocolException("GCM tag 长度非法");
            IntPtr alg = IntPtr.Zero;
            IntPtr hKey = IntPtr.Zero;
            GCHandle keyObjPin = default(GCHandle);
            GCHandle nPin = default(GCHandle), aPin = default(GCHandle), tPin = default(GCHandle);
            GCHandle iPin = default(GCHandle), oPin = default(GCHandle), dPin = default(GCHandle);
            byte[] dummy = new byte[1];
            try
            {
                Check(BCryptOpenAlgorithmProvider(out alg, AesAlg, null, 0),
                      "BCryptOpenAlgorithmProvider(AES)");
                byte[] mode = System.Text.Encoding.Unicode.GetBytes("ChainingModeGCM\0");
                Check(BCryptSetProperty(alg, "ChainingMode", mode, (uint)mode.Length, 0),
                      "BCryptSetProperty(ChainingMode)");
                byte[] lenBuf = new byte[4];
                uint got;
                Check(BCryptGetProperty(alg, "ObjectLength", lenBuf, 4, out got, 0),
                      "BCryptGetProperty(ObjectLength)");
                uint objLen = BitConverter.ToUInt32(lenBuf, 0);
                byte[] keyObj = new byte[objLen];
                keyObjPin = GCHandle.Alloc(keyObj, GCHandleType.Pinned);
                Check(BCryptGenerateSymmetricKey(alg, out hKey, keyObjPin.AddrOfPinnedObject(),
                                                 objLen, key, (uint)key.Length, 0),
                      "BCryptGenerateSymmetricKey");
                IntPtr pN, pA, pT, pI, pO;
                nPin = Pin(nonce, out pN);
                aPin = Pin(aad, out pA);
                tPin = Pin(tag, out pT);
                byte[] output = new byte[input.Length];
                if (input.Length == 0)
                {
                    dPin = Pin(dummy, out pI);
                    pO = pI;
                }
                else
                {
                    iPin = Pin(input, out pI);
                    oPin = Pin(output, out pO);
                }
                AuthInfo info = new AuthInfo();
                info.cbSize = (uint)Marshal.SizeOf(typeof(AuthInfo));
                info.dwInfoVersion = AuthInfoVersion;
                info.pbNonce = pN;
                info.cbNonce = (uint)nonce.Length;
                info.pbAuthData = pA;
                info.cbAuthData = aad == null ? 0u : (uint)aad.Length;
                info.pbTag = pT;
                info.cbTag = 16;
                uint resultLen;
                uint status;
                if (encrypt)
                    status = BCryptEncrypt(hKey, pI, (uint)input.Length, ref info,
                                           IntPtr.Zero, 0, pO, (uint)output.Length,
                                           out resultLen, 0);
                else
                    status = BCryptDecrypt(hKey, pI, (uint)input.Length, ref info,
                                           IntPtr.Zero, 0, pO, (uint)output.Length,
                                           out resultLen, 0);
                if (status != 0) return null;
                if (resultLen != input.Length)
                    throw new ProtocolException("AES-GCM 输出长度异常: " + resultLen);
                if (encrypt)
                {
                    byte[] sealed_ = new byte[output.Length + 16];
                    Buffer.BlockCopy(output, 0, sealed_, 0, output.Length);
                    Buffer.BlockCopy(tag, 0, sealed_, output.Length, 16);
                    return sealed_;
                }
                return output;
            }
            finally
            {
                if (hKey != IntPtr.Zero) BCryptDestroyKey(hKey);
                if (keyObjPin.IsAllocated) keyObjPin.Free();
                Free(nPin); Free(aPin); Free(tPin); Free(iPin); Free(oPin); Free(dPin);
                if (alg != IntPtr.Zero) BCryptCloseAlgorithmProvider(alg, 0);
            }
        }

        public static byte[] AesGcmSeal(byte[] key, byte[] nonce, byte[] pt, byte[] aad)
        {
            return AesGcmCore(true, key, nonce, pt, aad, new byte[16]);
        }

        public static byte[] AesGcmOpen(byte[] key, byte[] nonce, byte[] sealed_, byte[] aad)
        {
            if (sealed_ == null || sealed_.Length < 16) return null;
            int n = sealed_.Length - 16;
            byte[] ct = new byte[n];
            byte[] tag = new byte[16];
            Buffer.BlockCopy(sealed_, 0, ct, 0, n);
            Buffer.BlockCopy(sealed_, n, tag, 0, 16);
            return AesGcmCore(false, key, nonce, ct, aad, tag);
        }

        public static V4SecureChannel DeriveChannel(byte[] e1, byte[] e2, byte[] cNonce,
                                                    byte[] sNonce, byte[] psk, bool isServer)
        {
            if (e1 == null || e2 == null || psk == null
                || e1.Length != 32 || e2.Length != 32 || psk.Length != 32)
                throw new ProtocolException("v4 密钥材料长度非法");
            byte[] ikm = Crypt.Cat(e1, e2, psk);
            byte[] salt = Crypt.Sha256(Crypt.Cat(cNonce, sNonce));
            byte[] okm = Crypt.HkdfSha256(ikm, salt, ProtoGen.HKDF_INFO_V4, 72);
            byte[] k1 = new byte[32]; Buffer.BlockCopy(okm, 0, k1, 0, 32);
            byte[] k2 = new byte[32]; Buffer.BlockCopy(okm, 32, k2, 0, 32);
            byte[] iv1 = new byte[4]; Buffer.BlockCopy(okm, 64, iv1, 0, 4);
            byte[] iv2 = new byte[4]; Buffer.BlockCopy(okm, 68, iv2, 0, 4);
            var ch = new V4SecureChannel();
            if (isServer) { ch.TxKey = k2; ch.RxKey = k1; ch.TxIv = iv2; ch.RxIv = iv1; }
            else { ch.TxKey = k1; ch.RxKey = k2; ch.TxIv = iv1; ch.RxIv = iv2; }
            ch.IsServer = isServer;
            return ch;
        }
    }

    public class V4SecureChannel : SecureChannel
    {
        readonly object _v4Lock = new object();
        ulong _rxSeen, _rxWindow;
        static readonly byte[] MAGIC = ProtoGen.MAGIC;

        byte[] Nonce(byte[] iv, ulong seq)
        {
            byte[] n = new byte[12];
            Buffer.BlockCopy(iv, 0, n, 0, 4);
            for (int i = 0; i < 8; i++)
                n[4 + i] = (byte)((seq >> (56 - 8 * i)) & 0xFF);
            return n;
        }

        static byte[] Aad(bool server)
        {
            return new byte[] { MAGIC[0], MAGIC[1], server ? (byte)'S' : (byte)'C',
                                (byte)ProtoGen.PROTOCOL_VERSION_SUITE,
                                (byte)ProtoGen.CRYPTO_SUITE_STANDARD };
        }

        public override byte[] Seal(byte[] payload)
        {
            if (payload.Length + 16 > MAX_FRAME)
                throw new ProtocolException("帧过大: " + payload.Length);
            byte[] ct;
            lock (_v4Lock)
            {
                ct = V4Crypto.AesGcmSeal(TxKey, Nonce(TxIv, TxSeq), payload, Aad(IsServer));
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

        public override byte[] Open(byte[] sealed_)
        {
            if (sealed_ == null || sealed_.Length < 16) return null;
            byte[] aad = Aad(!IsServer);
            lock (_v4Lock)
            {
                byte[] pt = V4Crypto.AesGcmOpen(RxKey, Nonce(RxIv, RxSeq), sealed_, aad);
                if (pt != null) { MarkSeen(RxSeq); RxSeq++; return pt; }
                for (int back = 1; back <= ProtoGen.REORDER_WINDOW; back++)
                {
                    if (RxSeq < (ulong)back) break;
                    ulong cand = RxSeq - (ulong)back;
                    if (AlreadySeen(cand)) continue;
                    pt = V4Crypto.AesGcmOpen(RxKey, Nonce(RxIv, cand), sealed_, aad);
                    if (pt == null) continue;
                    MarkSeen(cand);
                    return pt;
                }
            }
            return null;
        }

        bool AlreadySeen(ulong seq)
        {
            if (seq > _rxSeen) return false;
            if (_rxSeen - seq >= (ulong)ProtoGen.REPLAY_WINDOW) return true;
            return (_rxWindow & ((ulong)1 << (int)(_rxSeen - seq))) != 0;
        }

        void MarkSeen(ulong seq)
        {
            if (seq > _rxSeen)
            {
                ulong shift = seq - _rxSeen;
                _rxWindow = (shift >= 64) ? 1UL : ((_rxWindow << (int)shift) | 1UL);
                _rxSeen = seq;
            }
            else
            {
                _rxWindow |= (ulong)1 << (int)(_rxSeen - seq);
            }
        }
    }
}
