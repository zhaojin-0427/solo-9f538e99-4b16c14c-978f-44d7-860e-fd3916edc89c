#!/usr/bin/env python3
"""ETC 车道机断网补传受理服务（仅依赖 Python 标准库）。

接口：
  POST /api/v1/packets                  上传补传包（application/octet-stream，
                                        支持 Content-Length 与 chunked 编码）
  GET  /api/v1/cards/<card_no>/balance  按卡号查余额
  GET  /api/v1/health                   健康检查

设计要点（满足 64 MiB 包 / 48 MiB 常驻内存约束）：
  * 请求体以 64 KiB 块流式落盘到数据目录下的临时文件，超过 64 MiB 立即 413；
  * 解析为两遍流式扫描（校验 → 事务内入账），不在内存中暂存记录；
  * 入账在单个 SQLite 事务内完成：损坏/冲突 → 回滚，一笔不记；
  * 响应中的各卡余额变动由 SQL 聚合逐行流式写出（chunked 编码）；
  * 单个请求的任何异常都被捕获并返回 JSON，服务不退出。
"""

import argparse
import json
import os
import re
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import protocol
from protocol import parse_stream
from store import ConflictError, Ledger

MAX_PACKET = 64 * 1024 * 1024  # 64 MiB
CHUNK = 64 * 1024


class TooLarge(Exception):
    pass


def _dontneed(path):
    """提示内核回收临时文件页缓存，压低常驻内存。"""
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        finally:
            os.close(fd)
    except (OSError, AttributeError):
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "ETCReTransmit/1.0"

    def setup(self):
        super().setup()
        self.connection.settimeout(300)

    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    # ---------- 响应辅助 ----------
    def _send_json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _begin_chunked(self, code=200):
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()

    def _chunk(self, data):
        if isinstance(data, str):
            data = data.encode("utf-8")
        self.wfile.write(("%x\r\n" % len(data)).encode("ascii") + data + b"\r\n")

    def _end_chunked(self):
        self.wfile.write(b"0\r\n\r\n")

    def _safe_500(self, e):
        try:
            self._send_json(500, {"status": "error",
                                  "error": {"reason": "内部错误", "detail": str(e)}})
        except Exception:
            pass

    # ---------- 路由 ----------
    def do_GET(self):
        try:
            path = self.path.split("?", 1)[0]
            if path in ("/api/v1/health", "/healthz"):
                return self._send_json(200, {"status": "ok"})
            m = re.fullmatch(r"/api/v1/cards/([^/]+)/balance", path)
            if m:
                card = unquote(m.group(1))
                row = self.server.ledger.balance(card)
                if row is None:
                    return self._send_json(404, {"error": "卡号不存在", "card": card})
                return self._send_json(200, {"card": card, "balance": row[0],
                                             "records": row[1]})
            if path == "/":
                return self._send_json(200, {
                    "service": "etc-retransmit",
                    "endpoints": ["POST /api/v1/packets",
                                  "GET /api/v1/cards/<card_no>/balance",
                                  "GET /api/v1/health"]})
            return self._send_json(404, {"error": "not found"})
        except BrokenPipeError:
            pass
        except Exception as e:  # 任何异常都不允许拖垮服务
            self._safe_500(e)

    def do_POST(self):
        try:
            path = self.path.split("?", 1)[0]
            if path != "/api/v1/packets":
                return self._send_json(404, {"error": "not found"})
            self._handle_upload()
        except BrokenPipeError:
            pass
        except Exception as e:
            self._safe_500(e)

    # ---------- 上传受理 ----------
    def _handle_upload(self):
        length_h = self.headers.get("Content-Length")
        chunked = "chunked" in (self.headers.get("Transfer-Encoding") or "").lower()
        if not chunked and length_h is None:
            return self._send_json(400, {"error": "缺少 Content-Length"})
        clen = None
        if length_h is not None:
            try:
                clen = int(length_h)
            except ValueError:
                return self._send_json(400, {"error": "Content-Length 非法"})
            if clen < 0:
                return self._send_json(400, {"error": "Content-Length 非法"})
            if clen > MAX_PACKET:
                self.close_connection = True  # 未读请求体，必须关连接
                return self._send_json(413, {"error": "包超过 64 MiB 上限"})

        fd, tmp = tempfile.mkstemp(prefix="pkt-", dir=self.server.tmpdir)
        try:
            with os.fdopen(fd, "wb") as out:
                try:
                    size = self._spool(out, chunked, clen)
                except TooLarge:
                    self.close_connection = True
                    return self._send_json(413, {"error": "包超过 64 MiB 上限"})
                except (ConnectionError, ValueError):
                    return  # 客户端中断：静默丢弃，等待下一个请求
            _dontneed(tmp)
            with self.server.upload_lock:  # 受理串行化，内存峰值可控
                self._process(tmp, size)
        finally:
            try:
                os.unlink(tmp)
            except OSError:
                pass

    def _spool(self, out, chunked, clen):
        """把请求体流式写入临时文件，返回字节数；超过上限抛 TooLarge。"""
        total = 0
        if chunked:
            while True:
                line = self.rfile.readline(65537)
                if not line:
                    raise ConnectionError("eof")
                n = int(line.strip().split(b";")[0], 16)
                if n == 0:
                    while True:
                        t = self.rfile.readline(65537)
                        if t in (b"\r\n", b"\n", b""):
                            break
                    break
                if n > MAX_PACKET:
                    raise TooLarge()
                left = n
                while left > 0:
                    data = self.rfile.read(min(CHUNK, left))
                    if not data:
                        raise ConnectionError("eof")
                    out.write(data)
                    total += len(data)
                    left -= len(data)
                    if total > MAX_PACKET:
                        raise TooLarge()
                self.rfile.read(2)  # 块尾 CRLF
        else:
            remaining = clen
            while remaining > 0:
                data = self.rfile.read(min(CHUNK, remaining))
                if not data:
                    raise ConnectionError("eof")
                out.write(data)
                total += len(data)
                remaining -= len(data)
                if total > MAX_PACKET:
                    raise TooLarge()
        return total

    def _process(self, path, size):
        ledger = self.server.ledger
        with open(path, "rb") as f:
            res = parse_stream(f, size)
        _dontneed(path)

        if res.error is not None and not res.truncated:
            # 包损坏：一笔不记
            return self._send_json(422, {
                "status": "rejected", "applied": 0, "skipped": 0,
                "records": res.count, "balances": [],
                "error": res.error.to_dict()})
        if res.truncated and res.error.seq == 0:
            # 包头都不完整：不视为可受理的截断包
            return self._send_json(422, {
                "status": "rejected", "applied": 0, "skipped": 0,
                "records": 0, "balances": [],
                "error": res.error.to_dict()})
        try:
            batch_id, applied, skipped = ledger.apply(path, size)
        except ConflictError as ce:
            return self._send_json(409, {
                "status": "conflict", "applied": 0, "skipped": 0,
                "records": res.count, "balances": [],
                "error": {"seq": ce.seq, "offset": ce.offset,
                          "reason": "流水号冲突", "detail": ce.detail,
                          "serial": ce.serial}})
        _dontneed(path)

        status = "accepted" if res.error is None else "partial"
        err_json = ("null" if res.error is None
                    else json.dumps(res.error.to_dict(), ensure_ascii=False))
        # 余额变动逐行流式写出，避免大卡量时占用内存
        self._begin_chunked(200)
        self._chunk('{"status":%s,"batch_id":%d,"applied":%d,"skipped":%d,'
                    '"records":%d,"balances":['
                    % (json.dumps(status), batch_id, applied, skipped, res.count))
        first = True
        buf = []
        buflen = 0
        balances = ledger.batch_balances(batch_id)
        try:
            for card, change, balance in balances:
                frag = '%s{"card":%s,"change":%d,"balance":%d}' % (
                    "" if first else ",", json.dumps(card, ensure_ascii=False),
                    change, balance)
                first = False
                buf.append(frag)
                buflen += len(frag)
                if buflen >= 48 * 1024:
                    self._chunk("".join(buf))
                    buf, buflen = [], 0
        finally:
            balances.close()
        if buf:
            self._chunk("".join(buf))
        self._chunk('],"error":%s}' % err_json)
        self._end_chunked()


def main():
    ap = argparse.ArgumentParser(description="ETC 车道机断网补传受理服务")
    ap.add_argument("--host", default=os.environ.get("HOST", "0.0.0.0"))
    ap.add_argument("--port", type=int,
                    default=int(os.environ.get("PORT", "8080")))
    ap.add_argument("--data-dir", default=os.environ.get("DATA_DIR", "/data"))
    args = ap.parse_args()

    os.makedirs(args.data_dir, exist_ok=True)
    tmpdir = os.path.join(args.data_dir, "tmp")
    os.makedirs(tmpdir, exist_ok=True)
    ledger = Ledger(os.path.join(args.data_dir, "ledger.db"))

    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    srv.daemon_threads = True
    srv.ledger = ledger
    srv.upload_lock = threading.Lock()
    srv.tmpdir = tmpdir
    sys.stderr.write("listening on %s:%d, data dir %s\n"
                     % (args.host, args.port, args.data_dir))
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
