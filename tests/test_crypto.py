import os
import sys
# 从本文件位置反推仓库根，别写死盘符：换机/换目录就跑不起来。
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from yitian.common.purecrypto import (x25519, x25519_base, chacha20_block,
                                      chacha20_xor, poly1305, aead_seal, aead_open,
                                      hkdf_sha256)
import binascii

ok = True

def check(name, got, exp):
    global ok
    good = got == exp
    ok = ok and good
    print(("PASS " if good else "FAIL ") + name)
    if not good:
        print("  got:", binascii.hexlify(got).decode())
        print("  exp:", binascii.hexlify(exp).decode())

# --- RFC 7748 5.2 vector 1 ---
k = bytes.fromhex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4")
u = bytes.fromhex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c")
check("x25519 rfc7748 #1", x25519(k, u),
      bytes.fromhex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"))

# --- RFC 7748 6.1 DH vector ---
a = bytes.fromhex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
b = bytes.fromhex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
check("x25519 pub a", x25519_base(a),
      bytes.fromhex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
check("x25519 dh shared",
      x25519(a, x25519_base(b)),
      bytes.fromhex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"))

# --- RFC 8439 2.4.2 ChaCha20 block ---
key = bytes(range(32))
nonce = bytes.fromhex("000000000000004a00000000")
blk = chacha20_block(key, 1, nonce)
# RFC 8439 §2.4.2 权威向量（以 cryptography 库交叉核对，见 tests/_xcheck.py）
check("chacha20 block first4", blk[:4], bytes.fromhex("224f51f3"))
check("chacha20 block last4", blk[-4:], bytes.fromhex("f07d41b7"))

# --- RFC 8439 2.5.2 poly1305 ---
pkey = bytes.fromhex("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b")
check("poly1305 rfc8439", poly1305(b"Cryptographic Forum Research Group", pkey),
      bytes.fromhex("a8061dc1305136c6c22b8baf0c0127a9"))

# --- RFC 8439 2.8.2 AEAD ---
aead_key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
aead_nonce = bytes.fromhex("070000004041424344454647")
aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
pt = (b"Ladies and Gentlemen of the class of '99: If I could offer you "
      b"only one tip for the future, sunscreen would be it.")
sealed = aead_seal(aead_key, aead_nonce, pt, aad)
print("  aead tag:", binascii.hexlify(sealed[-16:]).decode())
check("aead roundtrip", aead_open(aead_key, aead_nonce, sealed, aad), pt)

# 篡改必须报错
try:
    bad = bytearray(sealed); bad[3] ^= 1
    aead_open(aead_key, aead_nonce, bytes(bad), aad)
    print("FAIL aead tamper detect"); ok = False
except Exception:
    print("PASS aead tamper detect")

# --- HKDF RFC 5869 test case 1 ---
okm = hkdf_sha256(b"\x0b" * 22, bytes.fromhex("000102030405060708090a0b0c"),
                  bytes.fromhex("f0f1f2f3f4f5f6f7f8f9"), 42)
check("hkdf rfc5869 #1", okm,
      bytes.fromhex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"))

print("\nRESULT:", "ALL PASS" if ok else "FAILURES")
sys.exit(0 if ok else 1)
