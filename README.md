# 离线 SSTable 压实 + 快照区间凭证服务（FastAPI）

磁盘紧张时对挂载目录中的 JSONL 模拟 SSTable 做**最小字节**压实，同时保证所有
在用读快照与最新读取的结果不变。服务全程只读挂载目录，自身不写盘。

在压实之外，新增**摘要 / 取证 / 离线核验**能力：冷备回填历史配置时，同一个键
的值可能被多个快照共用。持有原表的一方为选定的挂载 SSTable 生成摘要，接收方
事先留存；之后接收方即使**没有原表**，也能凭摘要 + 签名凭证核准键、值和完整
有效区间，并判断待回填的快照是否落在其中。

## 1. 数据模型与约束

- 挂载目录（容器内 `/data`，由环境变量 `SSTABLE_DATA_DIR` 指定）下最多 **8** 份
  `*.jsonl`，每行一个 JSON 对象，且文件内按 `(key, seq)` 严格升序：
  ```json
  {"key": "alpha", "seq": 2, "value": "a-v2"}
  ```
- `value` 为 `null` 表示删除（tombstone）。
- 同一 `key` 跨全部文件最多 **12** 行，且 `seq` 全局互异。
- 行字节代价 = 原始行 UTF-8 字节数 + 1（产物每行固定带 `\n`）。
- 快照语义：key 在快照 `s` 下取所有 `seq <= s` 行中序号最大者；无行或该行是
  tombstone 都视为**缺失**。省略快照即取最新（等价 `s = +inf`）。
- **试用表限制**：摘要/凭证接口要求所选表中 `value` 只能是**字符串或 null**，
  其他类型返回 400（压实接口不受此限制）。

## 2. API

| 方法/路径 | 说明 |
| --- | --- |
| `GET /files` | 列出挂载目录中的 SSTable 文件 |
| `GET /keys/{key}?snapshot=&file=` | 单键读取；`snapshot` 省略取最新，`file` 省略查全部文件；缺失返回 404 |
| `POST /compact` | 入参 `files`（待合并文件名）、`snapshots`（在用快照序号）、`max_bytes`（产物字节上限） |
| `POST /digests` | 入参 `files`；为所选表生成可分发的**摘要句柄** |
| `GET /evidence/{key}?digest=&snapshot=` | 按摘要、键、快照取证；返回命中值、有效区间与签名凭证 |
| `POST /receipts/verify` | 离线核验凭证；不读取原表 |
| `GET /receipts/key` | 获取 Ed25519 公钥与密钥标识 |

`POST /compact` 成功（200）返回：

```json
{
  "content": "...原行拼接，按 (key, seq) 有序，每行带 \\n...",
  "byte_count": 366,
  "max_bytes": 1000,
  "kept_lines": [{"key": "alpha", "seq": 1, "value": "a-v1",
                  "source": "sstable-1.jsonl", "bytes": 44}],
  "dropped_count": 1,
  "snapshots": [1, 2]
}
```

- 产物**只取所选文件的原行**，不改写、不重序列化；未选文件原样保留并继续参与读。
- 当最小所需字节 `> max_bytes` 时返回 **413**，响应体只有一个字段：
  ```json
  {"min_required_bytes": 366}
  ```
- 数据/请求不合法返回 400（如排序错误、重复序号、超过 12 行、文件不存在、路径穿越）；
  请求体 schema 不合法返回 422。

## 3. 压实算法

逐 key 独立求解（字节代价可加，全局最优 = 各 key 最优之和）：

1. 该 key 的行按 `seq` 升序，划分为“所选文件行”（可删）与“未选文件行”（必留）。
2. 观测点 = 提交的全部快照 + `+inf`（最新读取），先算出压实前每个观测点的目标状态
   （具体 value 或 MISSING）。
3. 枚举所选行的全部子集（每 key ≤ 12 行 → 至多 4096 个子集），把未选行与子集合并，
   校验每个观测点的获胜状态是否与目标完全一致（tombstone 与具体值不可互替）。
4. 在所有可行子集中取**总字节最小**者；平局依次按行数少、最高保留序号大（偏向更新的行）、
   bitmask 小决定，保证结果确定可复现。
5. 各 key 保留行汇总后按 `(key, seq)` 排序，逐行用**原始文本 + `\n`** 拼接。

关键正确性直觉：一行能被删除，当且仅当存在另一条被保留的行，在它原本决定读取结果的
每个观测点上给出相同状态；未选文件的行会“挡住”跨区间的替代，因此枚举时始终在表里。

## 4. 摘要、有效区间与凭证

### 4.1 摘要（digest）

`POST /digests` 为所选文件构造两级 Merkle 树：

1. **键子树**：每个 key 的全部行按 `seq` 升序做叶子，叶子哈希绑定
   `(key, seq, value_hash)`，其中 `value_hash = SHA256(value 的规范 JSON)`。
2. **键索引树**：所有 key 按字典序做叶子，叶子哈希绑定
   `(key, 子树根, 版本数)`，其根即整表 `merkle_root`。

返回的 `digest` 是自包含句柄 `dsg1.<base64url(JSON)>`，JSON 只含文件名、根、行数、
键数、树高——**不含任何键名或值**。接收方留存它，即可在服务端换表后继续核验旧凭证。

奇数节点复制末节点补齐，因此每个节点都有兄弟，树高固定为 `ceil(log2(叶子数))`，
每个证明的旁证数恰好等于该树高。

### 4.2 有效区间

`GET /evidence/{key}?digest=&snapshot=` 在所选表内取 `seq <= snapshot` 的最高版本：

- 区间为 `[from_seq, to_seq)`，`from_seq` = 命中版本序号，**含左端**；
- `to_seq` = **同键下一版本的序号**，**不含右端**；
- 下一版本即使值是删除（tombstone）或与当前值相同，也照样截断区间；
- 末版没有下一版本，`to_seq = null`（无上界）。
- 区间**以所选表为准**：未被 `files` 选中的文件不参与上界计算，也不影响摘要。
- 快照下无可见值（无任何版本，或命中 tombstone）返回 **404**，不签发凭证。

例（`data/` 示例表，`alpha` 的 `seq` 为 1/2/3，其中 2 与 3 值同为 `a-v2`）：

| 快照 | 命中 seq | 区间 |
| --- | --- | --- |
| 1 | 1 | `[1, 2)` |
| 2 | 2 | `[2, 3)` — 下一版同值也截断 |
| 3 | 3 | `[3, +∞)` — 末版无上界 |

`beta` 在 `seq=2` 是删除：快照 1 命中 `[1, 2)`，快照 ≥2 返回 404。

### 4.3 凭证（receipt）

凭证是自包含的 JSON，服务端用 Ed25519 私钥对载荷签名，含：

- `merkle_root` / `subtree_root` / `row_count` / `key_count` / `tree_height`；
- `key` / `seq` / `value_hash`；
- `interval: {from_seq, to_seq}`；
- `proof`：命中叶子在该键子树中的 Merkle 包含证明；
- `next`：同键下一版本的叶子证明（值只给哈希，不给明文）；
- `key_proof`：该键子树根在键索引树中的包含证明；
- `key_id` / `issued_at` / `signature`。

**旁证只含哈希**：`proof`/`next` 只走同一键子树，`key_proof` 只走键索引路径，
不会出现其他键的键名或值；证明里的其他值仅以 `value_hash` 形式出现。凭证中哈希
总数 ≤ `3 * ceil(log2(行数))`，随总行数**按对数增长**（`/receipts/verify` 的
`counts` 检查也强制此上界）。

### 4.4 离线核验

`POST /receipts/verify` 入参：

```json
{
  "receipt": { "...服务端签发的凭证..." },
  "key": "alpha",
  "value": "a-v2",
  "snapshot": 2,
  "digest": "dsg1....",
  "public_key": "Base64 Ed25519 公钥（可选，省略用服务端密钥）"
}
```

接收方**不需要原表**，核验会独立完成：

- `signature` / `key_id`：凭证真实且由预期密钥签发；
- `digest`：凭证根等于留存的摘要句柄中的根；
- `key` / `value` / `value_type`：待回填的键值一致，值限字符串或 null；
- `proof` / `next_proof` / `key_proof`：命中叶子、下一版本叶子都能重算出该键子树根，
  且子树根经键索引证明锚定到整表根；
- `next_adjacent`：下一版本叶子在子树中恰好紧邻命中叶子（即“同键下一版本”）；
- `interval_next` / `interval_last` / `interval_anchor`：上界确实是下一版本序号；
  末版则上界必须为空且命中叶子是子树最后一叶；
- `counts`：行数/键数/树高/哈希数自洽且对数上界成立；
- `digest_meta`：凭证中的行数/键数/树高与留存摘要一致（仅给出 `digest` 时评估）；
- `snapshot_in_interval`：待回填快照落在 `[from_seq, to_seq)` 内。

响应中有两个结论：

- `authentic`：凭证真实性 + 区间自洽（签名、证明、区间锚定、计数）。即使换表后
  拿旧凭证对照**另一张表**的摘要核验，它仍为 `true`，便于区分“凭证是假的”与
  “凭证是真的、只是不属于这张表”。
- `valid`：全部检查通过，即凭证真实、属于该摘要、键值一致且快照落在区间内。

### 4.5 换表

- 摘要与当前挂载表不符（同文件名、内容变化，或文件增删导致根变化）时，
  `GET /evidence` 返回 **409** 且**拒绝签发**新凭证。
- 已发出的凭证不受影响：凭证自包含、签名保护，凭留存的旧摘要 + 公钥仍可离线核验，
  此时 `authentic = true`、`digest = true`、`valid = true`。
- 用**新表**摘要核验旧凭证时 `valid = false` 且 `digest = false`。

## 5. 启动（Docker Compose）

```bash
docker compose up --build
# 数据目录以只读方式挂载到容器 /data，端口 8000
./scripts/demo_requests.sh
# /docs 可交互演示摘要、取证与核验
open http://127.0.0.1:8000/docs
```

签名种子通过环境变量 `RECEIPT_SIGNING_SEED`（64 位十六进制）注入；省略时使用固定的
演示种子，保证容器重启后旧凭证仍可核验。生产环境务必显式设置。

不用 Docker 时的本地启动：

```bash
pip install -r requirements.txt
SSTABLE_DATA_DIR=./data uvicorn app.main:app --host 0.0.0.0 --port 8000
```

换表演示（自动起一份可写的独立实例、签发 → 改表 → 409 → 旧证可验）：

```bash
./scripts/demo_table_swap.sh
```

## 6. 自测

```bash
# 隔离模式运行，避免从数据目录加载到同名恶意模块
PYTHONPATH=. python3 -P -m pytest tests/ -q
```

覆盖：

- 压实：同值去重/影子化、未选文件参与读、tombstone 不可互替、空产物、
  12 行穷举交叉验证最小字节、快照/最新读取语义、404、413 只报字节数、400/422 校验、
  输出有序且仅含原行。
- 凭证：版本交界（含同值截断、删除截断、末版无上界）、快照落在版本之间、404；
  签名/键/值/摘要/公钥/各字段篡改检测；弃钥重签后的伪造区间仍被证明与区间锚定拒绝；
  旁证只含哈希且数量 ≤ `3*ceil(log2(行数))`；摘要句柄往返与非法输入；
  换表拒签 + 旧证可验 + 新摘要不匹配；所选表定义区间；值类型限制；API 全流程与
  `/docs`、`/openapi.json`。

## 7. 目录结构

```
app/
  core.py       SSTable 加载/快照读取/最小字节压实（纯逻辑）
  merkle.py     两级 Merkle 树 + Ed25519（纯标准库） + 凭证编码
  receipts.py   摘要句柄、版本区间、凭证签发与离线核验
  main.py       FastAPI 路由
  schemas.py    Pydantic 请求/响应模型
data/           示例 SSTable（3 份 JSONL）
tests/          pytest 自测（临时目录隔离）
scripts/        curl 演示与换表演示
Dockerfile, docker-compose.yml, requirements.txt
```

## 8. 已知边界

- Ed25519 为 RFC 8032 的纯 Python 最小实现（已用标准向量验证），未做常量时间/
  侧信道加固；生产应换用经过审计的库或 KMS。签名种子从环境变量读入。
- 服务仍只读挂载目录；摘要与凭证在每次请求时重算（数据规模上限为 8 文件、每键
  12 行），未做跨请求缓存。
- 演示用固定签名种子仅供本地试用，默认值不应视为生产密钥。
