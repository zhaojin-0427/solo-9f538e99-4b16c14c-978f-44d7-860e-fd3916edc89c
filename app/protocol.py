"""ETC 车道机断网补传二进制包协议（v1）——流式解析与校验。

字节格式（多字节整数均为小端序）：

  包头（8 字节）：
    0..3   魔数 b"ETCB"
    4..5   版本 uint16 = 1
    6..7   包头长度 uint16 = 8（>=8，预留扩展；扩展字节计入整包 CRC）

  记录（重复 N 笔）：
    rec_len  uint16   记录体长度（不含本字段与 rec_crc），合法范围 [12, 74]
    记录体 rec_len 字节：
      card_len    uint8            1..32
      card_no     card_len 字节    可打印 ASCII（0x21..0x7E）
      serial_len  uint8            1..32
      serial_no   serial_len 字节  可打印 ASCII
      amount      int64            金额（整数分，有符号；正=余额增加，负=扣费）
    rec_crc  uint32   CRC32(rec_len 字段 2 字节 ++ 记录体）

  包尾（8 字节）：
    total_count uint32  记录总笔数
    pkg_crc     uint32  CRC32（从包首第 0 字节到 total_count 末字节的所有字节）

CRC32 为 zlib.crc32（CRC-32/ISO-HDLC，初值 0）。

解析为单次前向扫描，常量内存：
  * 任一记录损坏（魔数错 / 长度越界 / CRC 不符 / 计数不符 / 字段非法）→ 整包拒绝；
  * 仅末尾截断（文件是某个合法包的前缀）→ 校验通过的完整前段有效；
  * 截断与损坏的判定：字节缺失（读不到）→ 截断；字节存在但非法 → 损坏。
    记录声明长度越过文件末尾视为截断（与"文件恰在该处被截断"不可区分）；
    记录体内部字段长度越过记录边界、rec_len 超出 [12,74] 视为长度越界（损坏）。
"""

import struct
import zlib

MAGIC = b"ETCB"
VERSION = 1
HEADER_SIZE = 8
TRAILER_SIZE = 8
MAX_FIELD = 32
MIN_BODY = 1 + 1 + 1 + 1 + 8   # card_len+最小卡号 + serial_len+最小流水号 + amount = 12
MAX_BODY = 1 + 32 + 1 + 32 + 8  # = 74

# 错误原因（对外 API 原样返回）
REASON_MAGIC = "魔数错"
REASON_VERSION = "版本不支持"
REASON_LENGTH = "长度越界"
REASON_CRC = "CRC不符"
REASON_TRUNC = "截断"
REASON_COUNT = "计数不符"
REASON_FIELD = "字段非法"


class PacketError(Exception):
    """包级错误。seq 为 1 起始的记录序号（0=包头，包尾错误=已解析记录数+1），
    offset 为出错记录/字段起始的 0 起始字节偏移。"""

    def __init__(self, reason, offset, seq, detail=""):
        super().__init__("%s @记录%d 偏移%d: %s" % (reason, seq, offset, detail))
        self.reason = reason
        self.offset = offset
        self.seq = seq
        self.detail = detail

    def to_dict(self):
        return {"seq": self.seq, "offset": self.offset,
                "reason": self.reason, "detail": self.detail}


class ParseResult:
    __slots__ = ("ok", "truncated", "count", "error")

    def __init__(self, ok, truncated, count, error):
        self.ok = ok                # 整包校验通过
        self.truncated = truncated  # 仅末尾截断：前 count 笔完整有效
        self.count = count          # 校验通过的完整记录数
        self.error = error          # PacketError 或 None


class _Reader:
    """小缓冲前向读取器，避免大量系统调用。"""

    __slots__ = ("f", "pos", "buf", "bpos", "_bufsize")

    def __init__(self, f, bufsize=1 << 16):
        self.f = f
        self.pos = 0
        self.buf = b""
        self.bpos = 0
        self._bufsize = bufsize

    def read(self, n):
        out = []
        need = n
        while need > 0:
            if self.bpos < len(self.buf):
                take = min(need, len(self.buf) - self.bpos)
                out.append(self.buf[self.bpos:self.bpos + take])
                self.bpos += take
                need -= take
            else:
                self.buf = self.f.read(self._bufsize)
                self.bpos = 0
                if not self.buf:
                    break
        data = b"".join(out)
        self.pos += len(data)
        return data


def _is_printable(b):
    return all(0x21 <= c <= 0x7E for c in b)


def _rej(reason, offset, seq, detail):
    return ParseResult(False, False, seq - 1 if seq > 0 else 0,
                       PacketError(reason, offset, seq, detail))


def parse_stream(f, size, on_record=None):
    """流式解析并校验一个包。

    f: 以 rb 打开、定位在包首的文件对象；size: 包总字节数。
    on_record(seq, offset, card, serial, amount): 对每笔校验通过的记录回调
    （回调抛出的异常原样向上传播）。
    返回 ParseResult：
      ok=True                整包合法；
      truncated=True         仅末尾截断，前 count 笔完整有效（error 描述截断点）；
      否则                   包损坏，一笔都不应记（error 描述首个坏记录）。
    """
    r = _Reader(f)
    crc = 0  # 整包 CRC：覆盖除最后 4 字节 pkg_crc 外的所有字节

    # ---- 包头 ----
    hdr = r.read(HEADER_SIZE)
    if len(hdr) < 4:
        if hdr and hdr != MAGIC[:len(hdr)]:
            return _rej(REASON_MAGIC, 0, 0, "魔数不匹配")
        return ParseResult(False, True, 0,
                           PacketError(REASON_TRUNC, len(hdr), 0, "包头不完整"))
    if hdr[:4] != MAGIC:
        return _rej(REASON_MAGIC, 0, 0, "魔数应为 %s" % (MAGIC,))
    if len(hdr) < HEADER_SIZE:
        return ParseResult(False, True, 0,
                           PacketError(REASON_TRUNC, len(hdr), 0, "包头不完整"))
    version, header_size = struct.unpack_from("<HH", hdr, 4)
    if version != VERSION:
        return _rej(REASON_VERSION, 4, 0, "不支持的版本 %d" % version)
    if header_size < HEADER_SIZE:
        return _rej(REASON_LENGTH, 6, 0,
                    "包头长度 %d 小于最小值 %d" % (header_size, HEADER_SIZE))
    crc = zlib.crc32(hdr, crc)
    if header_size > HEADER_SIZE:
        ext = r.read(header_size - HEADER_SIZE)
        if len(ext) < header_size - HEADER_SIZE:
            return ParseResult(False, True, 0,
                               PacketError(REASON_TRUNC, r.pos, 0, "包头扩展区不完整"))
        crc = zlib.crc32(ext, crc)
    if size - r.pos < TRAILER_SIZE:
        return ParseResult(False, True, 0,
                           PacketError(REASON_TRUNC, r.pos, 1, "包尾缺失"))

    # ---- 记录序列 + 包尾 ----
    count = 0
    while True:
        offset = r.pos
        remaining = size - offset
        if remaining == TRAILER_SIZE:
            tail = r.read(TRAILER_SIZE)
            total_count = struct.unpack_from("<I", tail, 0)[0]
            pkg_crc = struct.unpack_from("<I", tail, 4)[0]
            crc = zlib.crc32(tail[:4], crc)
            if total_count != count:
                return _rej(REASON_COUNT, offset, count + 1,
                            "包尾总笔数 %d 与实际记录数 %d 不符" % (total_count, count))
            if crc != pkg_crc:
                return _rej(REASON_CRC, offset, count + 1, "整包 CRC32 不符")
            return ParseResult(True, False, count, None)
        if remaining < TRAILER_SIZE:
            return ParseResult(False, True, count,
                               PacketError(REASON_TRUNC, offset, count + 1,
                                           "包尾缺失或不完整（剩余 %d 字节）" % remaining))
        # remaining > TRAILER_SIZE：应为一笔记录
        len_bytes = r.read(2)
        rec_len = struct.unpack("<H", len_bytes)[0]
        if rec_len < MIN_BODY or rec_len > MAX_BODY:
            return _rej(REASON_LENGTH, offset, count + 1,
                        "记录体长度 %d 超出合法范围 [%d,%d]" % (rec_len, MIN_BODY, MAX_BODY))
        rest = r.read(rec_len + 4)
        if len(rest) < rec_len + 4:
            return ParseResult(False, True, count,
                               PacketError(REASON_TRUNC, offset, count + 1,
                                           "记录声明 %d 字节记录体，包内剩余不足" % rec_len))
        body = rest[:rec_len]
        rec_crc = struct.unpack_from("<I", rest, rec_len)[0]
        card_len = body[0]
        if not (1 <= card_len <= MAX_FIELD) or 1 + card_len + 1 > rec_len:
            return _rej(REASON_LENGTH, offset, count + 1,
                        "卡号长度 %d 非法或越过记录边界（记录体 %d 字节）" % (card_len, rec_len))
        serial_len = body[1 + card_len]
        if not (1 <= serial_len <= MAX_FIELD) or \
                1 + card_len + 1 + serial_len + 8 != rec_len:
            return _rej(REASON_LENGTH, offset, count + 1,
                        "流水号长度 %d 越过记录边界或与记录体长度 %d 不符"
                        % (serial_len, rec_len))
        if zlib.crc32(len_bytes + body) != rec_crc:
            return _rej(REASON_CRC, offset, count + 1, "记录 CRC32 不符")
        card = body[1:1 + card_len]
        serial = body[2 + card_len:2 + card_len + serial_len]
        if not (_is_printable(card) and _is_printable(serial)):
            return _rej(REASON_FIELD, offset, count + 1, "卡号或流水号含非法字符")
        amount = struct.unpack_from("<q", body, 2 + card_len + serial_len)[0]
        crc = zlib.crc32(len_bytes + rest, crc)
        count += 1
        if on_record is not None:
            on_record(count, offset, card.decode("ascii"),
                      serial.decode("ascii"), amount)
