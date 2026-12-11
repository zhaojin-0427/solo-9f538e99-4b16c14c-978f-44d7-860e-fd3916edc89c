# ETC 车道机断网补传受理服务

收费站车道机回网后，将断网期间的扣费记录打成二进制补传包上传。本服务提供补传受理
API：流式解析、逐笔 CRC 校验、整包 CRC 校验、流水号幂等去重、末尾截断前段照记，
并按卡号累计余额。仅依赖 Python 3.11 标准库。

## 快速启动

```bash
# Docker Compose（推荐）
docker compose up --build

# 或本地直接运行（无需任何第三方依赖）
python3 app/server.py --host 0.0.0.0 --port 8080 --data-dir ./data
```

服务监听 `8080` 端口（`PORT`/`DATA_DIR` 环境变量可改）。Compose 配置中
`mem_limit: 48m`（无 swap），即题目要求的常驻内存上限；账本与上传临时文件
都落在命名卷 `packet-data`（`/data`）上。

## 二进制包格式（v1）

多字节整数均为小端序；CRC32 为 zlib CRC-32（ISO-HDLC，初值 0）。

```
包头 8 字节
  0..3   魔数 "ETCB"
  4..5   版本 uint16 = 1
  6..7   包头长度 uint16 = 8（>=8，预留扩展；扩展字节计入整包 CRC）

记录（重复 N 笔）
  rec_len  uint16   记录体长度（不含本字段与 rec_crc），合法范围 [12, 74]
  记录体 rec_len 字节
    card_len    uint8           1..32
    card_no     card_len 字节   可打印 ASCII（0x21..0x7E）
    serial_len  uint8           1..32
    serial_no   serial_len 字节 可打印 ASCII，全局唯一流水号
    amount      int64           金额（整数分，有符号；正=余额增加，负=扣费）
  rec_crc  uint32   CRC32(rec_len 字段 2 字节 ++ 记录体）

包尾 8 字节
  total_count uint32  记录总笔数
  pkg_crc     uint32  CRC32（从包首第 0 字节到 total_count 末字节的所有字节）
```

## API

### `POST /api/v1/packets`

上传一个补传包（请求体即二进制包，`Content-Length` 或 `chunked` 编码均可，
单包最大 64 MiB，超限返回 413）。响应 JSON：

```json
{
  "status": "accepted | partial | rejected | conflict",
  "batch_id": 5,
  "applied": 2,          // 本次新入账笔数
  "skipped": 3,          // 重传跳过笔数（同流水号同参数，不重复扣）
  "records": 5,          // 包内校验通过的完整记录数
  "balances": [{"card": "CARD000001", "change": -1550, "balance": -3100}],
  "error": null
}
```

| 情形 | HTTP | status | 入账 |
|---|---|---|---|
| 整包校验通过 | 200 | `accepted` | 全部新记录入账，重传笔跳过 |
| 仅末尾截断 | 200 | `partial` | 校验通过的完整前段照记，`error` 标出截断点 |
| 记录/整包损坏 | 422 | `rejected` | 一笔不记，`error` 标出首个坏记录 |
| 同流水号参数不同 | 409 | `conflict` | 一笔不记（整批回滚） |
| 包超过 64 MiB | 413 | — | 一笔不记 |

`error` 对象：`{"seq": 记录序号, "offset": 字节偏移, "reason": 原因, "detail": 说明}`。
`seq` 为 1 起始的记录序号（`0` 表示包头，包尾错误为已解析记录数+1），`offset`
为 0 起始字节偏移。`reason` 取值：`魔数错`、`版本不支持`、`长度越界`、`CRC不符`、
`截断`、`计数不符`、`字段非法`、`流水号冲突`。

```bash
curl -s -X POST --data-binary @samples/valid_3.bin http://localhost:8080/api/v1/packets
```

### `GET /api/v1/cards/<card_no>/balance`

按卡号查余额：`{"card": "...", "balance": -3100, "records": 4}`；
卡号不存在返回 404。余额单位：分（负值表示累计扣费）。

### `GET /api/v1/health`

健康检查，返回 `{"status": "ok"}`。

## 受理语义

- **原子性**：任一记录损坏、整包 CRC 不符、总笔数不符，或同流水号参数不同
  （409）时，整批在一个 SQLite 事务内回滚，一笔都不记。
- **末尾截断**：完整且 CRC 通过的前段照记（`partial`），截断点之后丢弃；
  车道机随后重传完整包时，已入账的笔按流水号跳过，不重复扣。
- **幂等去重**：流水号全局唯一。同流水号同参数（卡号、金额）→ 跳过；
  同流水号不同参数 → 409 整批拒绝。包内重复流水号同样适用。
- **截断与损坏的判定**：字节缺失（读不到）判 `截断`；字节存在但非法判损坏。
  记录声明长度越过文件末尾视为截断（与"文件恰在该处被截断"不可区分）；
  记录体内部字段长度越过记录边界、`rec_len` 超出 `[12,74]` 判 `长度越界`。
  包头本身不完整（连包头都读不全）不视为可受理的截断包，返回 422。
- **坏包不拖垮服务**：每个请求独立 try/except，解析在临时文件上进行，
  坏包之后照常处理下一个包。

## 内存设计（64 MiB 包 / 48 MiB 常驻内存）

- 请求体以 64 KiB 块流式落盘到数据目录临时文件（非 tmpfs），超限立即 413；
- 解析为两遍流式扫描（校验 → 事务内入账），记录不进入内存暂存；
- 各卡余额变动由 SQL `GROUP BY` 聚合逐行产出，响应以 chunked 编码流式写出；
- SQLite 页缓存限制约 1 MiB，临时文件写入后 `posix_fadvise(DONTNEED)`
  提示内核回收页缓存；
- 上传受理串行化（同一时间只处理一个包），内存峰值可控。

实测：受理恰为 64 MiB、152 万笔的包时，服务进程 VmHWM ≈ 25 MiB（< 48 MiB）。

## 测试与样包

```bash
tests/run_tests.sh            # 端到端测试（38 项，输出到 $SOLO_CHECK_OUTPUT_DIR 或 mktemp 目录）
python3 tools/make_samples.py # 重新生成 samples/ 下的样包
```

`samples/` 随附合法样包与各类坏包：

| 文件 | 说明 |
|---|---|
| `valid_3.bin` / `valid_5.bin` / `valid_empty.bin` | 合法包（3 笔 / 5 笔 / 0 笔） |
| `bad_magic.bin` / `bad_version.bin` | 魔数错 / 版本不支持 |
| `bad_rec_crc.bin` | 第 3 笔记录 CRC 不符 |
| `bad_pkg_crc.bin` / `bad_count.bin` | 整包 CRC 不符 / 总笔数不符 |
| `bad_len_card.bin` / `bad_len_reclen.bin` / `bad_len_mismatch.bin` | 长度越界三种形态 |
| `bad_field.bin` | 卡号含非法字符 |
| `trunc_mid_record.bin` / `trunc_mid_len.bin` | 第 4 笔记录体 / 长度前缀被截断 |
| `trunc_mid_trailer.bin` / `trunc_no_trailer.bin` | 包尾被截断 / 包尾整体缺失 |

端到端测试覆盖：合法包、重传去重、409 冲突（含截断前段冲突、包内冲突）、
全部坏包类型与错误定位（序号/偏移/原因）、截断部分受理与重传补齐、余额查询、
chunked 上传、64 MiB 边界大包与内存峰值断言、超上限 413、坏包后服务照常。

## 目录结构

```
app/protocol.py    协议解析与校验（流式，常量内存）
app/store.py       SQLite 账本（WAL，流水号唯一，整批事务）
app/server.py      HTTP 服务（stdlib http.server，流式上传/响应）
tools/packetbuild.py  补传包构造工具（样包生成与测试共用）
tools/make_samples.py 样包生成
samples/           合法样包与各类坏包
tests/test_service.py / run_tests.sh  端到端测试
Dockerfile / docker-compose.yml       容器化交付（mem_limit 48m）
```
