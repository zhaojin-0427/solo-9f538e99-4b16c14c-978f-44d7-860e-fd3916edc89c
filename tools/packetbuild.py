"""补传包构造工具：供样包生成与测试共用（见 protocol.py 的格式定义）。"""

import os
import struct
import sys
import zlib

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "app"))
import protocol  # noqa: E402


def record(card, serial, amount, card_len=None, serial_len=None,
           rec_len=None, pad=b"\0", fix_crc=True):
    """构造一笔记录。card/serial 可为 str 或 bytes；
    card_len/serial_len/rec_len 可覆盖默认值以构造坏包。"""
    c = card.encode("ascii") if isinstance(card, str) else card
    s = serial.encode("ascii") if isinstance(serial, str) else serial
    clen = len(c) if card_len is None else card_len
    slen = len(s) if serial_len is None else serial_len
    body = bytes([clen]) + c + bytes([slen]) + s + struct.pack("<q", amount)
    rl = len(body) if rec_len is None else rec_len
    if rl > len(body):
        body = body + pad * (rl - len(body))
    r = struct.pack("<H", rl) + body
    crc = zlib.crc32(r) if fix_crc else 0
    return r + struct.pack("<I", crc)


def packet(records, magic=protocol.MAGIC, version=protocol.VERSION,
           header_size=protocol.HEADER_SIZE, count=None, pkg_crc_delta=0):
    """把记录字节串打包。count/pkg_crc_delta 可覆盖以构造坏包。"""
    out = bytearray()
    out += magic + struct.pack("<HH", version, header_size)
    if header_size > protocol.HEADER_SIZE:
        out += b"\0" * (header_size - protocol.HEADER_SIZE)
    for r in records:
        out += r
    out += struct.pack("<I", len(records) if count is None else count)
    out += struct.pack("<I", zlib.crc32(bytes(out)) ^ pkg_crc_delta)
    return bytes(out)


def offsets(records, header_size=protocol.HEADER_SIZE):
    """各记录起始字节偏移（用于核对错误定位）。"""
    offs = []
    p = header_size
    for r in records:
        offs.append(p)
        p += len(r)
    return offs
