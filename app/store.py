"""账本存储：SQLite（WAL），流水号全局唯一去重，整批事务提交。

表：
  batches(id, ts, applied, skipped, status)  每次受理一个批次
  ledger(serial PK, card, amount, batch)     每笔入账记录；余额 = 按卡 SUM(amount)

去重/冲突语义：
  同流水号 + 同参数（卡号、金额） → 跳过（车道机重传不重复扣）；
  同流水号 + 不同参数           → ConflictError，整批回滚，一笔不记。
"""

import sqlite3

import protocol

SCHEMA = """
CREATE TABLE IF NOT EXISTS batches(
  id      INTEGER PRIMARY KEY AUTOINCREMENT,
  ts      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  applied INTEGER NOT NULL DEFAULT 0,
  skipped INTEGER NOT NULL DEFAULT 0,
  status  TEXT NOT NULL DEFAULT 'open'
);
CREATE TABLE IF NOT EXISTS ledger(
  serial TEXT PRIMARY KEY,
  card   TEXT NOT NULL,
  amount INTEGER NOT NULL,
  batch  INTEGER NOT NULL REFERENCES batches(id)
);
CREATE INDEX IF NOT EXISTS idx_ledger_card ON ledger(card);
"""

BALANCES_SQL = """
SELECT card,
       SUM(CASE WHEN batch = ? THEN amount ELSE 0 END) AS change,
       SUM(amount) AS balance
FROM ledger
WHERE card IN (SELECT card FROM ledger WHERE batch = ?)
GROUP BY card
ORDER BY card
"""


class ConflictError(Exception):
    def __init__(self, serial, seq, offset, card, amount, existing):
        self.serial = serial
        self.seq = seq
        self.offset = offset
        self.detail = ("流水号 %s 已登记为 card=%s amount=%d，本次为 card=%s amount=%d"
                       % (serial, existing[0], existing[1], card, amount))
        super().__init__(self.detail)


class Ledger:
    def __init__(self, path):
        self.path = path
        self._w = sqlite3.connect(path, isolation_level=None,
                                  check_same_thread=False)
        self._w.execute("PRAGMA journal_mode=WAL")
        self._w.execute("PRAGMA synchronous=NORMAL")
        self._w.execute("PRAGMA cache_size=-1024")   # 限制 SQLite 页缓存约 1 MiB
        self._w.execute("PRAGMA busy_timeout=15000")
        self._w.execute("PRAGMA temp_store=FILE")
        self._w.executescript(SCHEMA)

    def apply(self, pkt_path, pkt_size):
        """第二遍流式解析并在单个事务内入账有效前段。
        返回 (batch_id, applied, skipped)；冲突时回滚并抛 ConflictError。"""
        cur = self._w.cursor()
        cur.execute("BEGIN IMMEDIATE")
        try:
            cur.execute("INSERT INTO batches(applied,skipped,status) VALUES(0,0,'open')")
            batch_id = cur.lastrowid
            stats = {"applied": 0, "skipped": 0}

            def on_record(seq, offset, card, serial, amount):
                try:
                    cur.execute(
                        "INSERT INTO ledger(serial,card,amount,batch) VALUES(?,?,?,?)",
                        (serial, card, amount, batch_id))
                    stats["applied"] += 1
                except sqlite3.IntegrityError:
                    row = cur.execute(
                        "SELECT card,amount FROM ledger WHERE serial=?",
                        (serial,)).fetchone()
                    if row is not None and row[0] == card and row[1] == amount:
                        stats["skipped"] += 1   # 重传：同流水号同参数，不再重复扣
                    else:
                        raise ConflictError(serial, seq, offset, card, amount, row)

            with open(pkt_path, "rb") as f:
                protocol.parse_stream(f, pkt_size, on_record=on_record)
            cur.execute(
                "UPDATE batches SET applied=?,skipped=?,status='committed' WHERE id=?",
                (stats["applied"], stats["skipped"], batch_id))
            cur.execute("COMMIT")
            return batch_id, stats["applied"], stats["skipped"]
        except BaseException:
            cur.execute("ROLLBACK")
            raise

    def batch_balances(self, batch_id):
        """生成器：逐行产出 (card, change, balance)，调用方负责耗尽或关闭。"""
        con = sqlite3.connect(self.path, check_same_thread=False)
        try:
            con.execute("PRAGMA busy_timeout=15000")
            cur = con.execute(BALANCES_SQL, (batch_id, batch_id))
            for row in cur:
                yield row
        finally:
            con.close()

    def balance(self, card):
        """返回 (balance, records)；卡号不存在返回 None。"""
        con = sqlite3.connect(self.path, check_same_thread=False)
        try:
            con.execute("PRAGMA busy_timeout=15000")
            row = con.execute(
                "SELECT COUNT(*),COALESCE(SUM(amount),0) FROM ledger WHERE card=?",
                (card,)).fetchone()
            if row[0] == 0:
                return None
            return (row[1], row[0])
        finally:
            con.close()
