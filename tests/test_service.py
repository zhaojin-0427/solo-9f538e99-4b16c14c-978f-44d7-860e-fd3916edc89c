#!/usr/bin/env python3
"""补传受理服务端到端测试（仅标准库）。

启动被测服务子进程，覆盖：
  合法包 / 空包 / 重传去重 / 流水号冲突(409) / 各类坏包(422) /
  末尾截断部分受理 + 重传补齐 / 余额查询 / 64 MiB 边界大包与内存峰值 /
  超上限 413 / chunked 上传 / 坏包后服务照常。

用法： python3 tests/test_service.py --out <输出目录> [--port N]
"""

import argparse
import http.client
import json
import os
import struct
import subprocess
import sys
import tempfile
import time
import zlib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "app"))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import protocol  # noqa: E402
import packetbuild as pb  # noqa: E402

MAX_PACKET = 64 * 1024 * 1024
FAILURES = []


def check(name, cond, extra=""):
    print("%s %s %s" % ("PASS" if cond else "FAIL", name, extra))
    if not cond:
        FAILURES.append(name)


class Client:
    def __init__(self, port):
        self.port = port

    def request(self, method, path, body=None, chunked=False, raw_headers=None):
        con = http.client.HTTPConnection("127.0.0.1", self.port, timeout=300)
        if chunked and body is not None:
            con.putrequest("POST", path)
            con.putheader("Transfer-Encoding", "chunked")
            con.endheaders()
            for i in range(0, len(body), 65536):
                c = body[i:i + 65536]
                con.send(("%x\r\n" % len(c)).encode() + c + b"\r\n")
            con.send(b"0\r\n\r\n")
        elif raw_headers is not None:  # 只发头不发体（用于 413 预检）
            con.putrequest(method, path)
            for k, v in raw_headers.items():
                con.putheader(k, v)
            con.endheaders()
        else:
            con.request(method, path, body=body)
        resp = con.getresponse()
        data = resp.read()
        status = resp.status
        con.close()
        return status, data

    def upload(self, data, chunked=False):
        status, body = self.request("POST", "/api/v1/packets", body=data,
                                    chunked=chunked)
        return status, json.loads(body.decode("utf-8"))

    def balance(self, card):
        status, body = self.request("GET", "/api/v1/cards/%s/balance" % card)
        return status, json.loads(body.decode("utf-8"))


def wait_health(port, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            con = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            con.request("GET", "/api/v1/health")
            if con.getresponse().status == 200:
                con.close()
                return True
            con.close()
        except OSError:
            time.sleep(0.2)
    return False


def vmhwm_kb(pid):
    with open("/proc/%d/status" % pid) as f:
        for line in f:
            if line.startswith("VmHWM"):
                return int(line.split()[1])
    return 0


def make_big_packet(path, n=1525201, ncards=10000):
    """流式生成恰好 64 MiB 的合法包（借助包头扩展区凑整），返回各卡金额和。"""
    header_size = MAX_PACKET - 8 - n * 44  # 记录固定 44 字节
    assert protocol.HEADER_SIZE <= header_size < protocol.HEADER_SIZE + 44
    sums = {}
    crc = 0
    with open(path, "wb") as f:
        hdr = protocol.MAGIC + struct.pack("<HH", protocol.VERSION, header_size)
        hdr += b"\0" * (header_size - protocol.HEADER_SIZE)
        f.write(hdr)
        crc = zlib.crc32(hdr, crc)
        batch = bytearray()
        for i in range(n):
            card = "CARD%08d" % (i % ncards)
            serial = "BIG%013d" % i
            amount = -(i % 1000) - 1
            sums[card] = sums.get(card, 0) + amount
            r = pb.record(card, serial, amount)
            batch += r
            if len(batch) >= 1 << 20:
                f.write(batch)
                crc = zlib.crc32(bytes(batch), crc)
                batch = bytearray()
        if batch:
            f.write(batch)
            crc = zlib.crc32(bytes(batch), crc)
        tail = struct.pack("<I", n)
        f.write(tail)
        crc = zlib.crc32(tail, crc)
        f.write(struct.pack("<I", crc))
    assert os.path.getsize(path) == MAX_PACKET
    return sums


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--port", type=int, default=18089)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    data_dir = tempfile.mkdtemp(prefix="data-", dir=args.out)  # 每次运行全新账本
    log_path = os.path.join(args.out, "server.log")
    print("输出目录：%s" % args.out)

    logf = open(log_path, "wb")
    srv = subprocess.Popen(
        [sys.executable, os.path.join(ROOT, "app", "server.py"),
         "--host", "127.0.0.1", "--port", str(args.port),
         "--data-dir", data_dir],
        stdout=logf, stderr=logf)
    try:
        if not wait_health(args.port):
            print("FAIL 服务未能启动，日志：")
            logf.flush()
            with open(log_path) as f:
                print(f.read())
            return 1
        c = Client(args.port)
        samples = os.path.join(ROOT, "samples")

        def load(name):
            with open(os.path.join(samples, name), "rb") as f:
                return f.read()

        valid_3 = load("valid_3.bin")
        r5 = [pb.record("CARD000001", "S00000000101", -1250),
              pb.record("CARD000002", "S00000000102", -800),
              pb.record("CARD000001", "S00000000103", -300),
              pb.record("CARD000003", "S00000000104", -199),
              pb.record("CARD000002", "S00000000105", -50)]
        offs5 = pb.offsets(r5)
        valid_5 = pb.packet(r5)
        trailer_off5 = offs5[-1] + len(r5[-1])

        # 1. 健康检查
        st, body = c.request("GET", "/api/v1/health")
        check("health", st == 200)

        # 2. 合法 3 笔包
        st, r = c.upload(valid_3)
        ok = (st == 200 and r["status"] == "accepted" and r["applied"] == 3
              and r["skipped"] == 0 and r["error"] is None)
        bal = {b["card"]: b for b in r["balances"]}
        ok = ok and bal.get("CARD000001", {}).get("change") == -1550
        ok = ok and bal.get("CARD000001", {}).get("balance") == -1550
        ok = ok and bal.get("CARD000002", {}).get("change") == -800
        check("合法包 accepted", ok, json.dumps(r, ensure_ascii=False)[:200])

        # 3. 原包重传：不重复扣
        st, r = c.upload(valid_3)
        check("重传去重", st == 200 and r["applied"] == 0 and r["skipped"] == 3
              and r["balances"] == [], json.dumps(r, ensure_ascii=False)[:160])

        # 4. 同流水号不同金额 → 409，一笔不记
        conflict_pkt = pb.packet([pb.record("CARD000001", "S00000000001", -9999)])
        st, r = c.upload(conflict_pkt)
        check("流水号冲突 409", st == 409 and r["status"] == "conflict"
              and r["applied"] == 0 and r["error"]["reason"] == "流水号冲突",
              json.dumps(r, ensure_ascii=False)[:200])
        st, b = c.balance("CARD000001")
        check("冲突后余额未变", st == 200 and b["balance"] == -1550)

        # 5. 空包（0 笔）合法
        st, r = c.upload(load("valid_empty.bin"))
        check("空包合法", st == 200 and r["status"] == "accepted"
              and r["applied"] == 0)

        # 6. 魔数错
        st, r = c.upload(load("bad_magic.bin"))
        check("魔数错", st == 422 and r["error"]["reason"] == "魔数错"
              and r["error"]["seq"] == 0 and r["error"]["offset"] == 0
              and r["applied"] == 0, json.dumps(r, ensure_ascii=False))

        # 7. 版本不支持
        st, r = c.upload(load("bad_version.bin"))
        check("版本不支持", st == 422 and r["error"]["reason"] == "版本不支持")

        # 8. 记录 CRC 不符（第 3 笔）
        st, r = c.upload(load("bad_rec_crc.bin"))
        check("记录CRC不符", st == 422 and r["error"]["reason"] == "CRC不符"
              and r["error"]["seq"] == 3 and r["error"]["offset"] == offs5[2],
              json.dumps(r, ensure_ascii=False))

        # 9. 整包 CRC 不符
        st, r = c.upload(load("bad_pkg_crc.bin"))
        check("整包CRC不符", st == 422 and r["error"]["reason"] == "CRC不符"
              and r["error"]["seq"] == 6 and r["error"]["offset"] == trailer_off5)

        # 10. 总笔数不符
        st, r = c.upload(load("bad_count.bin"))
        check("计数不符", st == 422 and r["error"]["reason"] == "计数不符")

        # 11-13. 长度越界三种
        for name in ("bad_len_card", "bad_len_reclen", "bad_len_mismatch"):
            st, r = c.upload(load(name + ".bin"))
            check("长度越界 %s" % name,
                  st == 422 and r["error"]["reason"] == "长度越界"
                  and r["error"]["seq"] == 3,
                  json.dumps(r, ensure_ascii=False)[:160])

        # 14. 字段非法
        st, r = c.upload(load("bad_field.bin"))
        check("字段非法", st == 422 and r["error"]["reason"] == "字段非法")

        # 15. 末尾截断（第 4 笔记录体被截断）：前 3 笔记账
        st, r = c.upload(load("trunc_mid_record.bin"))
        check("截断部分受理", st == 200 and r["status"] == "partial"
              and r["applied"] == 3 and r["error"]["reason"] == "截断"
              and r["error"]["seq"] == 4 and r["error"]["offset"] == offs5[3],
              json.dumps(r, ensure_ascii=False)[:200])

        # 16. 重传完整包：补记 2 笔，已记 3 笔不重复扣
        st, r = c.upload(valid_5)
        bal = {b["card"]: b for b in r["balances"]}
        ok = (st == 200 and r["status"] == "accepted" and r["applied"] == 2
              and r["skipped"] == 3)
        check("截断后重传补齐", ok, json.dumps(r, ensure_ascii=False)[:200])
        st, b = c.balance("CARD000001")
        check("重传后余额正确(不重复扣)",
              st == 200 and b["balance"] == -1550 - 1250 - 300
              and b["records"] == 4,
              json.dumps(b, ensure_ascii=False))
        st, b = c.balance("CARD000002")
        check("CARD000002 余额", st == 200 and b["balance"] == -800 - 800 - 50)
        st, b = c.balance("CARD000003")
        check("CARD000003 余额", st == 200 and b["balance"] == -199)

        # 17. 包尾被截断：5 笔全记
        r5b = [pb.record("CARD000009", "S0000000020%d" % i, -10 * i)
               for i in range(1, 6)]
        pkt5b = pb.packet(r5b)
        st, r = c.upload(pkt5b[:-5])
        check("包尾截断-全记", st == 200 and r["status"] == "partial"
              and r["applied"] == 5 and r["error"]["reason"] == "截断")

        # 18. 包尾整体缺失：5 笔全记
        r5c = [pb.record("CARD000010", "S0000000030%d" % i, -7 * i)
               for i in range(1, 6)]
        st, r = c.upload(pb.packet(r5c)[:-8])
        check("包尾缺失-全记", st == 200 and r["status"] == "partial"
              and r["applied"] == 5)

        # 19. 长度前缀被截断（仅剩 1 字节）
        r5d = [pb.record("CARD000011", "S0000000040%d" % i, -3 * i)
               for i in range(1, 6)]
        offs5d = pb.offsets(r5d)
        st, r = c.upload(pb.packet(r5d)[:offs5d[3] + 1])
        check("长度前缀截断", st == 200 and r["status"] == "partial"
              and r["applied"] == 3 and r["error"]["reason"] == "截断"
              and r["error"]["seq"] == 4)

        # 20. 截断包内前段与账本冲突 → 409，一笔不记
        r_conf = [pb.record("CARD000001", "S00000000101", -1),
                  pb.record("CARD000099", "S00000000901", -1),
                  pb.record("CARD000099", "S00000000902", -1)]
        pkt_conf = pb.packet(r_conf)
        offs_conf = pb.offsets(r_conf)
        st, r = c.upload(pkt_conf[:offs_conf[2] + 3])  # 截断在第 3 笔
        check("截断前段冲突 409", st == 409 and r["status"] == "conflict"
              and r["applied"] == 0)
        st, b = c.balance("CARD000099")
        check("冲突回滚干净", st == 404)

        # 21. 空请求体 → 截断
        st, r = c.upload(b"")
        check("空请求体", st == 422 and r["error"]["reason"] == "截断"
              and r["error"]["seq"] == 0)

        # 22. 包内重复流水号（同参数）→ 记 1 笔跳 1 笔
        dup = pb.record("CARD000020", "S00000000501", -42)
        st, r = c.upload(pb.packet([dup, dup]))
        check("包内重复去重", st == 200 and r["applied"] == 1 and r["skipped"] == 1)

        # 23. 包内同流水号不同参数 → 409
        d1 = pb.record("CARD000021", "S00000000601", -1)
        d2 = pb.record("CARD000021", "S00000000601", -2)
        st, r = c.upload(pb.packet([d1, d2]))
        check("包内冲突 409", st == 409 and r["applied"] == 0)
        st, b = c.balance("CARD000021")
        check("包内冲突回滚", st == 404)

        # 24. chunked 编码上传
        r3e = [pb.record("CARD000030", "S0000000070%d" % i, -100 * i)
               for i in range(1, 4)]
        st, r = c.upload(pb.packet(r3e), chunked=True)
        check("chunked 上传", st == 200 and r["applied"] == 3)

        # 25. 余额查询：未知卡号 404
        st, b = c.balance("CARD999999")
        check("未知卡号 404", st == 404)

        # 26. 64 MiB 边界大包 + 内存峰值
        big_path = os.path.join(args.out, "big.bin")
        print("生成 64 MiB 测试包…")
        t0 = time.time()
        sums = make_big_packet(big_path)
        print("  生成耗时 %.1fs，开始上传" % (time.time() - t0))
        t0 = time.time()
        with open(big_path, "rb") as f:
            con = http.client.HTTPConnection("127.0.0.1", args.port, timeout=600)
            con.request("POST", "/api/v1/packets", body=f)
            resp = con.getresponse()
            big_resp = json.loads(resp.read().decode("utf-8"))
            big_status = resp.status
            con.close()
        print("  受理耗时 %.1fs" % (time.time() - t0))
        check("64MiB 大包受理", big_status == 200
              and big_resp["status"] == "accepted"
              and big_resp["applied"] == 1525201
              and big_resp["records"] == 1525201,
              "applied=%s" % big_resp.get("applied"))
        hwm = vmhwm_kb(srv.pid)
        check("内存峰值 < 48 MiB", hwm < 48 * 1024,
              "VmHWM=%.1f MiB" % (hwm / 1024.0))
        st, b = c.balance("CARD00000000")
        check("大包余额抽查", st == 200 and b["balance"] == sums["CARD00000000"])
        st, b = c.balance("CARD00009999")
        check("大包余额抽查2", st == 200 and b["balance"] == sums["CARD00009999"])

        # 27. 超过 64 MiB → 413（只发头）
        st, body = c.request("POST", "/api/v1/packets",
                             raw_headers={"Content-Length": str(MAX_PACKET + 1)})
        check("超上限 413", st == 413)

        # 28. 坏包/大包之后服务照常
        st, r = c.upload(valid_3)
        check("坏包后照常处理", st == 200 and r["applied"] == 0
              and r["skipped"] == 3)
        st, r = c.upload(load("bad_magic.bin"))
        check("再次坏包仍 422", st == 422 and r["error"]["reason"] == "魔数错")
        st, body = c.request("GET", "/api/v1/health")
        check("服务存活", st == 200)

        print()
        if FAILURES:
            print("失败 %d 项： %s" % (len(FAILURES), ", ".join(FAILURES)))
            return 1
        print("全部测试通过。服务日志：%s" % log_path)
        return 0
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=10)
        except subprocess.TimeoutExpired:
            srv.kill()
        logf.close()


if __name__ == "__main__":
    sys.exit(main())
