# -*- coding: utf-8 -*-
"""并发 seal/open 的正确性验证。

回归目标（本轮修掉的缺陷）：
  1. SecureChannel.seal() 里 tx_seq += 1 是非原子的读-改-写。两个线程
     同时 seal 会拿到同一个序号 → 同一 nonce 加密两条不同明文 →
     ChaCha20 密钥流重合，异或即得明文（密码学事故）。
  2. open() 的 rx_seq / rx_window 推进同样非原子，并发解密会双写。

验证方式：
  A. 16 线程各 seal 500 帧，同时在 aead_seal 上挂一个记录器，按实际
     调用顺序收集 nonce。要求：8000 个 nonce **两两不同**，且覆盖
     seq 0..7999 各一次。再用接收方按记录顺序逐条解密，必须 1:1 还原。
  B. 反向验证：手工把同一 nonce 用两次，证明密钥流确实完全重合 ——
     以此说明 A 的锁在防一件真实的事，不是摆设。
"""
import os
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from yitian.common import protocol as P
from yitian.common.protocol import SecureChannel

THREADS = 16
PER = 500
TOTAL = THREADS * PER


def make_pair():
    tx_key = os.urandom(32)
    rx_key = os.urandom(32)
    # IV 是 4 字节：nonce = iv(4) + seq(8) = 12 字节（见 make_keys 里
    # okm[64:68] / okm[68:72] 的切法，以及 SecureChannel._nonce）
    tx_iv = os.urandom(4)
    rx_iv = os.urandom(4)
    # 发送方 is_server=True → aad 用 b"S"；接收方 is_server=False → aad 用 b"C"
    tx = SecureChannel(tx_key, rx_key, tx_iv, rx_iv, is_server=True)
    rx = SecureChannel(rx_key, tx_key, rx_iv, tx_iv, is_server=False)
    return tx, rx


def test_concurrent_seal():
    tx, rx = make_pair()

    # 记录器：aead_seal 在 seal() 的 tx 锁内被调用，因此这里的追加顺序
    # 就是真实取号顺序。用它既能查 nonce 唯一性，也能把乱序的密文
    # 还原成「发送顺序」。
    log = []
    log_lock = threading.Lock()
    real_seal = P.aead_seal

    def rec(key, nonce, pt, aad=b""):
        ct = real_seal(key, nonce, pt, aad)
        with log_lock:
            log.append((nonce, pt, ct))
        return ct

    P.aead_seal = rec
    errs = []

    def worker(k):
        try:
            for i in range(PER):
                pt = ("t%02d-i%03d-%s" % (k, i, "x" * (i % 40))).encode()
                tx.seal(pt)
        except Exception as e:                       # noqa: BLE001
            errs.append("thread %d: %r" % (k, e))

    try:
        ts = [threading.Thread(target=worker, args=(k,)) for k in range(THREADS)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
    finally:
        P.aead_seal = real_seal

    if errs:
        return False, "线程异常: %s" % errs[:3]
    if len(log) != TOTAL:
        return False, "记录到 %d 帧，期望 %d" % (len(log), TOTAL)

    # ---- 核心断言：nonce 唯一 ----
    nonces = [n for n, _p, _c in log]
    uniq = set(nonces)
    if len(uniq) != TOTAL:
        # 找出重复的 nonce，直接报出它的序号（便于定位）
        seen, dup = set(), []
        for n in nonces:
            if n in seen:
                dup.append(n[-8:].hex())
            seen.add(n)
        return False, "nonce 重复 %d 个（seq 复用）: %s" % (
            TOTAL - len(uniq), dup[:6])

    # 序号必须从 0 连续到 TOTAL-1，各出现一次
    seqs = sorted(int.from_bytes(n[-8:], "big") for n in nonces)
    if seqs != list(range(TOTAL)):
        return False, "序号不连续：min=%d max=%d count=%d" % (
            seqs[0], seqs[-1], len(seqs))

    # ---- 按记录顺序解密，必须 1:1 还原 ----
    for idx, (_n, pt, ct) in enumerate(log):
        try:
            back = rx.open(ct)
        except Exception as e:                   # noqa: BLE001
            return False, "第 %d 帧解密失败: %r" % (idx, e)
        if back != pt:
            return False, "第 %d 帧明文不符: %r != %r" % (idx, back[:24], pt[:24])

    if rx.rx_seq != TOTAL:
        return False, "rx_seq=%d，期望 %d" % (rx.rx_seq, TOTAL)
    return True, "%d 线程 × %d 帧 = %d 帧 nonce 全唯一、序号连续、解密 1:1" % (
        THREADS, PER, TOTAL)


def test_nonce_reuse_is_fatal():
    """反向验证：手工制造同 nonce，两条密文密钥流必然重合。

    这条不是「为了通过」，而是为了证明 A 的锁真的在防一件真实的事：
    seal() 若不加锁，两个线程撞到同一 tx_seq 就会落到这个状态。
    """
    key = os.urandom(32)
    iv = os.urandom(4)
    aad = P.MAGIC + b"S"
    probe = SecureChannel(key, key, iv, iv, is_server=True)
    nonce = probe._nonce(iv, 7)
    a = b"A" * 64
    b = b"B" * 64
    ca = P.aead_seal(key, nonce, a, aad)
    cb = P.aead_seal(key, nonce, b, aad)
    x = bytes(i ^ j for i, j in zip(ca, cb))
    px = bytes(i ^ j for i, j in zip(a, b))
    same = (x[:64] == px)
    return same, ("同 nonce 下两条密文异或 == 明文异或（密钥流完全重合，"
                  "明文可直接还原）" if same else "未复现")


def main():
    ok1, m1 = test_concurrent_seal()
    print("[%s] 并发 seal/open: %s" % ("PASS" if ok1 else "FAIL", m1))
    ok2, m2 = test_nonce_reuse_is_fatal()
    print("[%s] nonce 复用危害验证: %s" % ("PASS" if ok2 else "FAIL", m2))
    print("RESULT: " + ("ALL PASS" if ok1 and ok2 else "FAILED"))
    return 0 if (ok1 and ok2) else 1


if __name__ == "__main__":
    sys.exit(main())
