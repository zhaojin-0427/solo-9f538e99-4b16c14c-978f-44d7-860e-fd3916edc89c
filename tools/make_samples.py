#!/usr/bin/env python3
"""生成样例补传包：合法包与各类坏包，写入 samples/（或指定目录）。

用法： python3 tools/make_samples.py [输出目录]
"""

import os
import struct
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import packetbuild as pb  # noqa: E402


def recs5(serial_base):
    """5 笔记录：3 张卡，金额（分）为负表示扣费。"""
    data = [
        ("CARD000001", "S%011d" % (serial_base + 1), -1250),
        ("CARD000002", "S%011d" % (serial_base + 2), -800),
        ("CARD000001", "S%011d" % (serial_base + 3), -300),
        ("CARD000003", "S%011d" % (serial_base + 4), -199),
        ("CARD000002", "S%011d" % (serial_base + 5), -50),
    ]
    return [pb.record(*t) for t in data]


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "samples")
    os.makedirs(outdir, exist_ok=True)

    def w(name, data):
        with open(os.path.join(outdir, name), "wb") as f:
            f.write(data)
        print("  %-28s %6d 字节" % (name, len(data)))

    r3 = [pb.record("CARD000001", "S00000000001", -1250),
          pb.record("CARD000002", "S00000000002", -800),
          pb.record("CARD000001", "S00000000003", -300)]
    r5 = recs5(100)
    offs5 = pb.offsets(r5)

    print("写入目录：%s" % os.path.abspath(outdir))
    # ---- 合法包 ----
    w("valid_3.bin", pb.packet(r3))                       # 3 笔，2 张卡
    w("valid_empty.bin", pb.packet([]))                   # 0 笔，合法
    w("valid_5.bin", pb.packet(r5))                       # 5 笔，3 张卡
    # ---- 坏包：包头 ----
    w("bad_magic.bin", pb.packet(r3, magic=b"ETCX"))      # 魔数错
    w("bad_version.bin", pb.packet(r3, version=9))        # 版本不支持
    # ---- 坏包：记录 CRC（第 3 笔 crc 翻转）----
    bad = bytearray(r5[2]); bad[-1] ^= 0xFF
    w("bad_rec_crc.bin", pb.packet(r5[:2] + [bytes(bad)] + r5[3:]))
    # ---- 坏包：整包 CRC / 总笔数 ----
    w("bad_pkg_crc.bin", pb.packet(r5, pkg_crc_delta=0xFFFFFFFF))
    w("bad_count.bin", pb.packet(r5, count=6))            # 实际 5 笔
    # ---- 坏包：长度越界 ----
    w("bad_len_card.bin", pb.packet(r5[:2] + [
        pb.record("CARD000001", "S00000000103", -300, card_len=64)] + r5[3:]))
    w("bad_len_reclen.bin", pb.packet(r5[:2] + [
        pb.record("CARD000001", "S00000000103", -300, rec_len=200)] + r5[3:]))
    w("bad_len_mismatch.bin", pb.packet(r5[:2] + [
        pb.record("CARD000001", "S00000000103", -300,
                  rec_len=len(r5[2]) - 6 + 5)] + r5[3:]))  # 记录体多 5 字节
    # ---- 坏包：字段非法（卡号含 0x01）----
    w("bad_field.bin", pb.packet(r5[:2] + [
        pb.record(b"CARD\x01\x02\x03\x04\x05\x06\x07\x08",
                  "S00000000103", -300)] + r5[3:]))
    # ---- 截断包（前段完整有效）----
    full5 = pb.packet(r5)
    w("trunc_mid_record.bin", full5[:offs5[3] + 7])       # 第 4 笔记录体被截断
    w("trunc_mid_len.bin", full5[:offs5[3] + 1])          # 第 4 笔长度前缀被截断
    w("trunc_mid_trailer.bin", full5[:-5])                # 包尾被截断
    w("trunc_no_trailer.bin", full5[:-8])                 # 包尾整体缺失
    print("完成。")


if __name__ == "__main__":
    main()
