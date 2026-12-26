#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""协议单一事实来源（SSOT）代码生成器。

读取 ``spec/protocol.json``，生成三端常量文件与跨端测试向量：

    yitian/common/protocol_gen.py                  Python 常量
    yitian/server/cs/Generated/YjProtoGen.cs       C# 常量
    yitian/android/java/yj/ProtoGen.java           Java 常量
    spec/test_vectors.json                         黄金测试向量（sid / psk / frame）

用法：
    python tools/codegen/gen_protocol.py          # 重新生成
    python tools/codegen/gen_protocol.py --check  # CI/测试：只校验不落盘，不一致退出 1

约束：只用标准库；生成的常量文件都是「机械产物」，不要手改。
"""
import hashlib
import hmac
import json
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SPEC_PATH = os.path.join(ROOT, "spec", "protocol.json")
VECTORS_PATH = os.path.join(ROOT, "spec", "test_vectors.json")
HEADER = "DO NOT EDIT - GENERATED FROM spec/protocol.json by tools/codegen/gen_protocol.py"

INT_KEYS = [
    "schema_version", "protocol_version", "protocol_version_host",
    "protocol_version_suite", "crypto_suite_legacy", "crypto_suite_standard",
    "host_uid_len", "build_id_len", "build_token_len", "eph_pub_len",
    "suite_id_len", "p256_pub_len",
    "client_nonce_len", "server_nonce_len", "proof_len",
    "hello_len_v2", "hello_len_v3", "hello_len_v4", "ack_len", "ack_len_v4", "max_frame",
    "key_len", "iv_len", "nonce_len", "tag_len",
    "replay_window", "reorder_window",
]
STR_KEYS = [
    "magic", "hkdf_info", "hkdf_info_v4", "psk_info", "sid_prefix", "sid2_prefix",
    "sid3_prefix", "host_uid_prefix", "aad_server", "aad_client",
]


def load_spec(path=SPEC_PATH):
    with open(path, "r", encoding="utf-8") as fh:
        spec = json.load(fh)
    validate_spec(spec)
    return spec


def validate_spec(spec):
    for k in INT_KEYS:
        v = spec.get(k)
        if isinstance(v, bool) or not isinstance(v, int) or v < 0:
            raise ValueError("spec.%s 必须是非负整数" % k)
    for k in STR_KEYS:
        if not isinstance(spec.get(k), str) or not spec[k]:
            raise ValueError("spec.%s 必须是非空字符串" % k)
    # 长度自洽：改长度时不能只改一半。
    want_v2 = 2 + 1 + spec["eph_pub_len"] + spec["client_nonce_len"] + spec["build_id_len"]
    if spec["hello_len_v2"] != want_v2:
        raise ValueError("hello_len_v2=%d 与字段长度合计 %d 不一致"
                         % (spec["hello_len_v2"], want_v2))
    if spec["hello_len_v3"] != spec["hello_len_v2"] + spec["host_uid_len"]:
        raise ValueError("hello_len_v3 必须等于 hello_len_v2 + host_uid_len")
    want_ack = 2 + 1 + spec["eph_pub_len"] + spec["server_nonce_len"] + spec["proof_len"]
    if spec["ack_len"] != want_ack:
        raise ValueError("ack_len=%d 与字段长度合计 %d 不一致" % (spec["ack_len"], want_ack))
    if spec["suite_id_len"] != 1 or spec["p256_pub_len"] != 65:
        raise ValueError("v4 套件只支持 1 字节 suite_id 与 65 字节未压缩 P-256 公钥")
    want_hello_v4 = (2 + 1 + spec["suite_id_len"] + spec["p256_pub_len"]
                     + spec["client_nonce_len"] + spec["build_id_len"] + spec["host_uid_len"])
    if spec["hello_len_v4"] != want_hello_v4:
        raise ValueError("hello_len_v4=%d 与字段长度合计 %d 不一致"
                         % (spec["hello_len_v4"], want_hello_v4))
    want_ack_v4 = (2 + 1 + spec["suite_id_len"] + spec["p256_pub_len"]
                   + spec["server_nonce_len"] + spec["proof_len"])
    if spec["ack_len_v4"] != want_ack_v4:
        raise ValueError("ack_len_v4=%d 与字段长度合计 %d 不一致"
                         % (spec["ack_len_v4"], want_ack_v4))
    if spec["protocol_version_suite"] <= spec["protocol_version_host"]:
        raise ValueError("protocol_version_suite 必须大于 protocol_version_host")
    if spec["crypto_suite_legacy"] == spec["crypto_suite_standard"]:
        raise ValueError("legacy 与 standard suite id 不能相同")
    if spec["protocol_version_host"] <= spec["protocol_version"]:
        raise ValueError("protocol_version_host 必须大于 protocol_version")
    for group in ("message_types", "task_status"):
        d = spec.get(group)
        if not isinstance(d, dict) or not d:
            raise ValueError("spec.%s 必须是非空对象" % group)
        for name, val in d.items():
            if not isinstance(name, str) or not name.isidentifier():
                raise ValueError("%s 里的名字非法: %r" % (group, name))
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise ValueError("%s.%s 必须是非负整数" % (group, name))


def _c_bytes(s):
    return "{ " + ", ".join("(byte)%d" % b for b in s.encode("ascii")) + " }"


def gen_python(spec):
    out = ['# -*- coding: utf-8 -*-', '# %s' % HEADER,
           '"""协议常量（单一事实来源：spec/protocol.json，勿手改）。"""', ""]
    out.append("MAGIC = %r" % spec["magic"].encode("ascii"))
    for k in INT_KEYS:
        if k == "schema_version":
            continue
        out.append("%s = %d" % (k.upper(), spec[k]))
    out.append('HKDF_INFO = %r' % spec["hkdf_info"].encode("ascii"))
    out.append('HKDF_INFO_V4 = %r' % spec["hkdf_info_v4"].encode("ascii"))
    out.append('PSK_INFO = %r' % spec["psk_info"].encode("ascii"))
    out.append('SID_PREFIX = %r' % spec["sid_prefix"].encode("ascii"))
    out.append('SID2_PREFIX = %r' % spec["sid2_prefix"].encode("ascii"))
    out.append('SID3_PREFIX = %r' % spec["sid3_prefix"].encode("ascii"))
    out.append('HOST_UID_PREFIX = %r' % spec["host_uid_prefix"].encode("ascii"))
    out.append('AAD_SERVER = %r' % spec["aad_server"].encode("ascii"))
    out.append('AAD_CLIENT = %r' % spec["aad_client"].encode("ascii"))
    out.append("")
    for name, val in spec["message_types"].items():
        out.append("%s = %d" % (name, val))
    for name, val in spec["task_status"].items():
        out.append("%s = %d" % (name, val))
    out.append("")
    out.append("MESSAGE_TYPES = %r" % dict(spec["message_types"]))
    out.append("TASK_STATUS = %r" % dict(spec["task_status"]))
    out.append("")
    return "\n".join(out)


def gen_csharp(spec):
    out = [
        "// <auto-generated>",
        "// %s" % HEADER,
        "// </auto-generated>",
        "using System.Text;",
        "",
        "namespace Yj",
        "{",
        "    public static class ProtoGen",
        "    {",
        "        public const int SCHEMA_VERSION = %d;" % spec["schema_version"],
        "        public const int PROTOCOL_VERSION = %d;" % spec["protocol_version"],
        "        public const int PROTOCOL_VERSION_HOST = %d;" % spec["protocol_version_host"],
        "        public const int PROTOCOL_VERSION_SUITE = %d;" % spec["protocol_version_suite"],
        "        public const int CRYPTO_SUITE_LEGACY = %d;" % spec["crypto_suite_legacy"],
        "        public const int CRYPTO_SUITE_STANDARD = %d;" % spec["crypto_suite_standard"],
        "        public const int HOST_UID_LEN = %d;" % spec["host_uid_len"],
        "        public const int BUILD_ID_LEN = %d;" % spec["build_id_len"],
        "        public const int BUILD_TOKEN_LEN = %d;" % spec["build_token_len"],
        "        public const int EPH_PUB_LEN = %d;" % spec["eph_pub_len"],
        "        public const int SUITE_ID_LEN = %d;" % spec["suite_id_len"],
        "        public const int P256_PUB_LEN = %d;" % spec["p256_pub_len"],
        "        public const int CLIENT_NONCE_LEN = %d;" % spec["client_nonce_len"],
        "        public const int SERVER_NONCE_LEN = %d;" % spec["server_nonce_len"],
        "        public const int PROOF_LEN = %d;" % spec["proof_len"],
        "        public const int HELLO_LEN_V2 = %d;" % spec["hello_len_v2"],
        "        public const int HELLO_LEN_V3 = %d;" % spec["hello_len_v3"],
        "        public const int HELLO_LEN_V4 = %d;" % spec["hello_len_v4"],
        "        public const int ACK_LEN = %d;" % spec["ack_len"],
        "        public const int ACK_LEN_V4 = %d;" % spec["ack_len_v4"],
        "        public const int MAX_FRAME = %d;" % spec["max_frame"],
        "        public const int KEY_LEN = %d;" % spec["key_len"],
        "        public const int IV_LEN = %d;" % spec["iv_len"],
        "        public const int NONCE_LEN = %d;" % spec["nonce_len"],
        "        public const int TAG_LEN = %d;" % spec["tag_len"],
        "        public const int REPLAY_WINDOW = %d;" % spec["replay_window"],
        "        public const int REORDER_WINDOW = %d;" % spec["reorder_window"],
        "        public static readonly byte[] MAGIC = %s;" % _c_bytes(spec["magic"]),
        "        public static readonly byte[] HKDF_INFO = Encoding.ASCII.GetBytes(%s);"
        % json.dumps(spec["hkdf_info"]),
        "        public static readonly byte[] HKDF_INFO_V4 = Encoding.ASCII.GetBytes(%s);"
        % json.dumps(spec["hkdf_info_v4"]),
        "        public static readonly byte[] PSK_INFO = Encoding.ASCII.GetBytes(%s);"
        % json.dumps(spec["psk_info"]),
        "        public static readonly byte[] SID_PREFIX = Encoding.ASCII.GetBytes(%s);"
        % json.dumps(spec["sid_prefix"]),
        "        public static readonly byte[] SID2_PREFIX = Encoding.ASCII.GetBytes(%s);"
        % json.dumps(spec["sid2_prefix"]),
        "        public static readonly byte[] SID3_PREFIX = Encoding.ASCII.GetBytes(%s);"
        % json.dumps(spec["sid3_prefix"]),
        "        public static readonly byte[] HOST_UID_PREFIX = Encoding.ASCII.GetBytes(%s);"
        % json.dumps(spec["host_uid_prefix"]),
        "        public static readonly byte[] AAD_SERVER = Encoding.ASCII.GetBytes(%s);"
        % json.dumps(spec["aad_server"]),
        "        public static readonly byte[] AAD_CLIENT = Encoding.ASCII.GetBytes(%s);"
        % json.dumps(spec["aad_client"]),
    ]
    for group in ("message_types", "task_status"):
        for name, val in spec[group].items():
            out.append("        public const int %s = %d;" % (name, val))
    out += ["    }", "}", ""]
    return "\n".join(out)


def gen_java(spec):
    out = [
        "// %s" % HEADER,
        "package yj;",
        "",
        "/** 协议常量（GENERATED，勿手改）。 */",
        "public final class ProtoGen {",
        "    private ProtoGen() {}",
        "    public static final int SCHEMA_VERSION = %d;" % spec["schema_version"],
        "    public static final int PROTOCOL_VERSION = %d;" % spec["protocol_version"],
        "    public static final int PROTOCOL_VERSION_HOST = %d;" % spec["protocol_version_host"],
        "    public static final int PROTOCOL_VERSION_SUITE = %d;" % spec["protocol_version_suite"],
        "    public static final int CRYPTO_SUITE_LEGACY = %d;" % spec["crypto_suite_legacy"],
        "    public static final int CRYPTO_SUITE_STANDARD = %d;" % spec["crypto_suite_standard"],
        "    public static final int HOST_UID_LEN = %d;" % spec["host_uid_len"],
        "    public static final int BUILD_ID_LEN = %d;" % spec["build_id_len"],
        "    public static final int BUILD_TOKEN_LEN = %d;" % spec["build_token_len"],
        "    public static final int EPH_PUB_LEN = %d;" % spec["eph_pub_len"],
        "    public static final int SUITE_ID_LEN = %d;" % spec["suite_id_len"],
        "    public static final int P256_PUB_LEN = %d;" % spec["p256_pub_len"],
        "    public static final int CLIENT_NONCE_LEN = %d;" % spec["client_nonce_len"],
        "    public static final int SERVER_NONCE_LEN = %d;" % spec["server_nonce_len"],
        "    public static final int PROOF_LEN = %d;" % spec["proof_len"],
        "    public static final int HELLO_LEN_V2 = %d;" % spec["hello_len_v2"],
        "    public static final int HELLO_LEN_V3 = %d;" % spec["hello_len_v3"],
        "    public static final int HELLO_LEN_V4 = %d;" % spec["hello_len_v4"],
        "    public static final int ACK_LEN = %d;" % spec["ack_len"],
        "    public static final int ACK_LEN_V4 = %d;" % spec["ack_len_v4"],
        "    public static final int MAX_FRAME = %d;" % spec["max_frame"],
        "    public static final int KEY_LEN = %d;" % spec["key_len"],
        "    public static final int IV_LEN = %d;" % spec["iv_len"],
        "    public static final int NONCE_LEN = %d;" % spec["nonce_len"],
        "    public static final int TAG_LEN = %d;" % spec["tag_len"],
        "    public static final int REPLAY_WINDOW = %d;" % spec["replay_window"],
        "    public static final int REORDER_WINDOW = %d;" % spec["reorder_window"],
        "    public static final byte[] MAGIC = { %s };"
        % ", ".join("'%s'" % ch for ch in spec["magic"]),
    ]
    for field, key in (("HKDF_INFO", "hkdf_info"), ("HKDF_INFO_V4", "hkdf_info_v4"),
                       ("PSK_INFO", "psk_info"),
                       ("SID_PREFIX", "sid_prefix"), ("SID2_PREFIX", "sid2_prefix"),
                       ("SID3_PREFIX", "sid3_prefix"), ("HOST_UID_PREFIX", "host_uid_prefix")):
        out.append("    public static final byte[] %s = utf8(%s);" % (field, json.dumps(spec[key])))
    for group in ("message_types", "task_status"):
        for name, val in spec[group].items():
            out.append("    public static final int %s = %d;" % (name, val))
    out += [
        "",
        "    private static byte[] utf8(String s) {",
        "        try {",
        "            return s.getBytes(\"UTF-8\");",
        "        } catch (Exception e) {",
        "            throw new RuntimeException(\"UTF-8 编码失败\", e);",
        "        }",
        "    }",
        "}",
        "",
    ]
    return "\n".join(out)


def _hkdf_sha256(ikm, salt, info, length):
    if not salt:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def gen_vectors(spec):
    """确定性黄金向量：三端（经各自测试）必须算出同样的字节。"""
    build_id = bytes.fromhex("00112233445566778899aabbccddeeff")
    host_uid = bytes.fromhex("0123456789abcdeffedcba9876543210")
    server_pub = bytes.fromhex("a05ffa827d6b4fc3553a6a9ab32aed97e27b94a73e47638db46a2d1675c67a48")
    build_token = bytes.fromhex("00112233445566778899aabbccddeeff" * 2)
    ip = "203.0.113.9"
    psk = _hkdf_sha256(build_token, server_pub, spec["psk_info"].encode("ascii"), 32)
    sid = hashlib.sha256(spec["sid_prefix"].encode("ascii") + build_id).hexdigest()[:16]
    sid2 = hashlib.sha256(spec["sid2_prefix"].encode("ascii") + build_id
                          + ip.encode("utf-8")).hexdigest()[:16]
    sid3 = hashlib.sha256(spec["sid3_prefix"].encode("ascii") + build_id
                          + host_uid).hexdigest()[:16]
    frames = []
    for payload in (b"", b"hello", bytes(range(16))):
        frames.append({"payload_hex": payload.hex(),
                       "framed_hex": (struct.pack(">I", len(payload)) + payload).hex()})
    return {
        "schema_version": spec["schema_version"],
        "_comment": HEADER,
        "vectors": {
            "session": {
                "build_id_hex": build_id.hex(), "host_uid_hex": host_uid.hex(),
                "ip": ip, "sid": sid, "sid2": sid2, "sid3": sid3,
            },
            "psk": {
                "server_pub_hex": server_pub.hex(), "build_token_hex": build_token.hex(),
                "psk_hex": psk.hex(),
            },
            "frames": frames,
            "hello_lens": {"v2": spec["hello_len_v2"], "v3": spec["hello_len_v3"],
                           "v4": spec["hello_len_v4"], "ack": spec["ack_len"],
                           "ack_v4": spec["ack_len_v4"]},
            "magic_hex": spec["magic"].encode("ascii").hex(),
        },
    }


def build_outputs(spec):
    return {
        os.path.join(ROOT, "yitian", "common", "protocol_gen.py"): gen_python(spec),
        os.path.join(ROOT, "yitian", "server", "cs", "Generated", "YjProtoGen.cs"): gen_csharp(spec),
        os.path.join(ROOT, "yitian", "android", "java", "yj", "ProtoGen.java"): gen_java(spec),
        VECTORS_PATH: json.dumps(gen_vectors(spec), indent=2, ensure_ascii=False) + "\n",
    }


def main(argv):
    check = "--check" in argv
    spec = load_spec()
    outputs = build_outputs(spec)
    stale = []
    for path, content in outputs.items():
        old = None
        if os.path.exists(path):
            with open(path, "r", encoding="utf-8") as fh:
                old = fh.read()
        if old == content:
            continue
        stale.append(os.path.relpath(path, ROOT).replace("\\", "/"))
        if not check:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(content)
    if check:
        if stale:
            print("SSOT 校验失败，以下文件与 spec/protocol.json 不同步：")
            for s in stale:
                print("  - " + s)
            print("请运行: python tools/codegen/gen_protocol.py")
            return 1
        print("SSOT OK: 三端生成文件与 spec/protocol.json 一致")
        return 0
    print("已生成/更新 %d 个文件（共 %d 个）:" % (len(stale), len(outputs)))
    for s in stale:
        print("  * " + s)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
