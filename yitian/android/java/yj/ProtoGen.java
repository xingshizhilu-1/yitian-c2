// DO NOT EDIT - GENERATED FROM spec/protocol.json by tools/codegen/gen_protocol.py
package yj;

/** 协议常量（GENERATED，勿手改）。 */
public final class ProtoGen {
    private ProtoGen() {}
    public static final int SCHEMA_VERSION = 1;
    public static final int PROTOCOL_VERSION = 2;
    public static final int PROTOCOL_VERSION_HOST = 3;
    public static final int PROTOCOL_VERSION_SUITE = 4;
    public static final int CRYPTO_SUITE_LEGACY = 1;
    public static final int CRYPTO_SUITE_STANDARD = 2;
    public static final int HOST_UID_LEN = 16;
    public static final int BUILD_ID_LEN = 16;
    public static final int BUILD_TOKEN_LEN = 32;
    public static final int EPH_PUB_LEN = 32;
    public static final int SUITE_ID_LEN = 1;
    public static final int P256_PUB_LEN = 65;
    public static final int CLIENT_NONCE_LEN = 16;
    public static final int SERVER_NONCE_LEN = 16;
    public static final int PROOF_LEN = 32;
    public static final int HELLO_LEN_V2 = 67;
    public static final int HELLO_LEN_V3 = 83;
    public static final int HELLO_LEN_V4 = 117;
    public static final int ACK_LEN = 83;
    public static final int ACK_LEN_V4 = 117;
    public static final int MAX_FRAME = 33554432;
    public static final int KEY_LEN = 32;
    public static final int IV_LEN = 4;
    public static final int NONCE_LEN = 12;
    public static final int TAG_LEN = 16;
    public static final int REPLAY_WINDOW = 16;
    public static final int REORDER_WINDOW = 16;
    public static final byte[] MAGIC = { 'Y', 'J' };
    public static final byte[] HKDF_INFO = utf8("yitian-v2-session");
    public static final byte[] HKDF_INFO_V4 = utf8("yitian-v4-session");
    public static final byte[] PSK_INFO = utf8("yitian-psk-v1");
    public static final byte[] SID_PREFIX = utf8("yj-sid");
    public static final byte[] SID2_PREFIX = utf8("yj-sid2");
    public static final byte[] SID3_PREFIX = utf8("yj-sid3");
    public static final byte[] HOST_UID_PREFIX = utf8("yj-huid");
    public static final int MSG_REGISTER = 1;
    public static final int MSG_REGISTER_ACK = 2;
    public static final int MSG_POLL = 3;
    public static final int MSG_TASK = 4;
    public static final int MSG_RESULT = 5;
    public static final int MSG_PING = 6;
    public static final int MSG_PONG = 7;
    public static final int MSG_STREAM = 8;
    public static final int MSG_ERROR = 9;
    public static final int MSG_CONTROL = 10;
    public static final int MSG_RELAY = 11;
    public static final int MSG_EVENT = 12;
    public static final int TASK_QUEUED = 0;
    public static final int TASK_SENT = 1;
    public static final int TASK_DONE = 2;
    public static final int TASK_FAILED = 3;

    private static byte[] utf8(String s) {
        try {
            return s.getBytes("UTF-8");
        } catch (Exception e) {
            throw new RuntimeException("UTF-8 编码失败", e);
        }
    }
}
