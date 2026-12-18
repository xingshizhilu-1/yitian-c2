// 密码学互通性自测：读入 Python 生成的向量，逐项计算并输出十六进制结果。
// 由 _cstest.py 驱动，仅供开发期校验，不参与植入体构建。

using System;
using System.IO;
using System.Text;
using System.Collections.Generic;

namespace Yj
{
    public static class SelfTest
    {
        static string Hex(byte[] b)
        {
            var sb = new StringBuilder(b.Length * 2);
            foreach (var x in b) sb.Append(x.ToString("x2"));
            return sb.ToString();
        }

        static byte[] Unhex(string s)
        {
            s = s.Trim();
            if (s.Length == 0) return new byte[0];
            byte[] o = new byte[s.Length / 2];
            for (int i = 0; i < o.Length; i++)
                o[i] = Convert.ToByte(s.Substring(i * 2, 2), 16);
            return o;
        }

        public static void Run(string[] args)
        {
            var lines = File.ReadAllLines(args[0], Encoding.UTF8);
            var outp = new List<string>();
            foreach (var line in lines)
            {
                if (line.Length == 0) continue;
                var f = line.Split(' ');
                string kind = f[0];
                try
                {
                    switch (kind)
                    {
                        case "x25519":
                            // x25519 <k_hex> <u_hex>
                            outp.Add("x25519 " + Hex(Crypt.X25519(Unhex(f[1]), Unhex(f[2]))));
                            break;
                        case "x25519base":
                            outp.Add("x25519base " + Hex(Crypt.X25519Base(Unhex(f[1]))));
                            break;
                        case "chacha20block":
                            // chacha20block <key> <counter> <nonce>
                            outp.Add("chacha20block " + Hex(Crypt.ChaCha20Block(
                                Unhex(f[1]), uint.Parse(f[2]), Unhex(f[3]))));
                            break;
                        case "poly1305":
                            outp.Add("poly1305 " + Hex(Crypt.Poly1305(Unhex(f[1]), Unhex(f[2]))));
                            break;
                        case "aeadseal":
                            outp.Add("aeadseal " + Hex(Crypt.AeadSeal(
                                Unhex(f[1]), Unhex(f[2]), Unhex(f[3]), Unhex(f[4]))));
                            break;
                        case "aeadopen":
                            {
                                byte[] r = Crypt.AeadOpen(Unhex(f[1]), Unhex(f[2]),
                                                          Unhex(f[3]), Unhex(f[4]));
                                outp.Add("aeadopen " + (r == null ? "FAIL" : Hex(r)));
                            }
                            break;
                        case "hkdf":
                            outp.Add("hkdf " + Hex(Crypt.HkdfSha256(
                                Unhex(f[1]), Unhex(f[2]), Unhex(f[3]), int.Parse(f[4]))));
                            break;
                        case "hmac":
                            outp.Add("hmac " + Hex(Crypt.HmacSha256(Unhex(f[1]), Unhex(f[2]))));
                            break;
                        case "sha256":
                            outp.Add("sha256 " + Hex(Crypt.Sha256(Unhex(f[1]))));
                            break;
                        default:
                            outp.Add("ERR 未知用例 " + kind);
                            break;
                    }
                }
                catch (Exception ex)
                {
                    outp.Add("ERR " + kind + " " + ex.GetType().Name + ": " + ex.Message);
                }
            }
            File.WriteAllLines(args[1], outp.ToArray(), new UTF8Encoding(false));
        }
    }
}
