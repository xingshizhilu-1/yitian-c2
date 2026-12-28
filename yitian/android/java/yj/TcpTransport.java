package yj;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;

/**
 * TCP 长连接传输（session 模式）。
 *
 * 与 Windows 版 TcpTransport 行为一致：
 *   1. Socket 连接 → 发 HELLO（67 字节明文）→ 读 ACK（83 字节明文）
 *   2. 之后所有信封走 SecureChannel.seal / open
 *   3. 读循环由 Agent 主线程阻塞调用 readEnvelope() 驱动
 *
 * 为什么要用 LinkedList 缓存待处理帧
 *   InputStream.read() 一次可能读到「1.5 个帧」，FrameReader.feed 会把
 *   完整帧吐出来、把半帧留在内部缓冲。完整帧可能不止一条，因此必须
 *   排队，等下一次 readEnvelope() 逐条吐出，否则会丢消息。
 */
public final class TcpTransport implements Agent.Transport {

    private Socket sock;
    private InputStream in;
    private OutputStream out;
    private Proto.Channel ch;
    private final Proto.FrameReader fr = new Proto.FrameReader();
    private final LinkedList<byte[]> pending = new LinkedList<byte[]>();
    private final Object sendLock = new Object();

    @Override
    public void connect() throws Exception {
        byte[] serverPub = Crypto.unhex(Cfg.SERVER_PUB_HEX);
        byte[] buildId = Crypto.unhex(Cfg.BUILD_ID_HEX);
        byte[] psk = Proto.derivePsk(serverPub, Crypto.unhex(Cfg.BUILD_TOKEN_HEX));

        sock = new Socket();
        sock.setTcpNoDelay(true);
        sock.connect(new InetSocketAddress(Cfg.HOST, Cfg.PORT), Cfg.CONNECT_TIMEOUT_MS);
        // 读超时用于心跳看门狗：15 秒无数据交给 sessionLoop 发 PING，
        // 40 秒仍无任何回包则断开重连，避免服务端重启后 socket 半开挂死。
        sock.setSoTimeout(15000);
        in = sock.getInputStream();
        out = sock.getOutputStream();

        byte[] hostUid = Recon.hostUid();
        byte[] p256 = (Cfg.SERVER_P256_PUB_HEX != null && Cfg.SERVER_P256_PUB_HEX.length() > 0)
                ? Crypto.unhex(Cfg.SERVER_P256_PUB_HEX) : null;
        Proto.Hello hello = (p256 != null)
                ? Proto.clientHelloV4(p256, buildId, hostUid)
                : Proto.clientHello(serverPub, buildId, hostUid);
        out.write(hello.packet);
        out.flush();

        byte[] ack = readExact(Proto.ackLenFor(hello.ver));
        ch = (p256 != null) ? Proto.clientFinishV4(p256, hello, ack, psk) : Proto.clientFinish(serverPub, hello, ack, psk);
    }

    private byte[] readExact(int n) throws Exception {
        byte[] buf = new byte[n];
        int got = 0;
        while (got < n) {
            int r = in.read(buf, got, n - got);
            if (r <= 0) throw new java.io.IOException("连接提前关闭");
            got += r;
        }
        return buf;
    }

    @Override
    public void send(byte[] envelope) throws Exception {
        if (ch == null) throw new java.io.IOException("未握手");
        byte[] blob = ch.seal(envelope);
        synchronized (sendLock) {
            out.write(blob);
            out.flush();
        }
    }

    @Override
    public Map<Object, Object> readEnvelope() throws Exception {
        while (pending.isEmpty()) {
            byte[] buf = new byte[65536];
            int n;
            try {
                n = in.read(buf);
            } catch (java.net.SocketTimeoutException te) {
                return null;   // 超时标记：由 sessionLoop 决定是否发 PING / 重连
            }
            if (n <= 0) return null;
            byte[] chunk = new byte[n];
            System.arraycopy(buf, 0, chunk, 0, n);
            List<byte[]> frames = fr.feed(chunk);
            for (byte[] sealed : frames) {
                try {
                    pending.add(ch.open(sealed));
                } catch (Proto.CodecException e) {
                    // 单帧解密失败不致命：可能是重放或乱序超窗，丢弃继续
                }
            }
        }
        byte[] pt = pending.removeFirst();
        return Proto.parseEnvelope(pt);
    }

    /** session 模式下 send 已直接推流，roundtrip 只做发送。 */
    @Override
    public List<Map<Object, Object>> roundtrip(byte[] envelope) throws Exception {
        send(envelope);
        return new ArrayList<Map<Object, Object>>();
    }

    public void close() {
        try { if (sock != null) sock.close(); } catch (Exception e) { }
        sock = null;
    }

    static byte[] join(byte[] a, byte[] b) {
        ByteArrayOutputStream o = new ByteArrayOutputStream();
        o.write(a, 0, a.length);
        o.write(b, 0, b.length);
        return o.toByteArray();
    }
}
