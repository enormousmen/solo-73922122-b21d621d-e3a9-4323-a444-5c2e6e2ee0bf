# 离线 SSTable 压实服务（FastAPI）

磁盘紧张时对挂载目录中的 JSONL 模拟 SSTable 做**最小字节**压实，同时保证所有
在用读快照与最新读取的结果不变。服务全程只读挂载目录，自身不写盘。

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

## 2. API

| 方法/路径 | 说明 |
| --- | --- |
| `GET /files` | 列出挂载目录中的 SSTable 文件 |
| `GET /keys/{key}?snapshot=&file=` | 单键读取；`snapshot` 省略取最新，`file` 省略查全部文件；缺失返回 404 |
| `POST /compact` | 入参 `files`（待合并文件名）、`snapshots`（在用快照序号）、`max_bytes`（产物字节上限） |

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

## 3. 最优化算法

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

## 4. 启动（Docker Compose）

```bash
docker compose up --build
# 数据目录以只读方式挂载到容器 /data，端口 8000
./scripts/demo_requests.sh
```

不用 Docker 时的本地启动：

```bash
pip install -r requirements.txt
SSTABLE_DATA_DIR=./data uvicorn app.main:app --host 0.0.0.0 --port 8000
```

## 5. 自测

```bash
# 隔离模式运行，避免从数据目录加载到同名恶意模块
PYTHONPATH=. python3 -P -m pytest tests/ -q
```

覆盖：同值去重/影子化、未选文件参与读、tombstone 不可互替、空产物、12 行穷举交叉验证
最小字节、快照/最新读取语义、404、413 只报字节数、400/422 校验、输出有序且仅含原行。

## 6. 目录结构

```
app/            FastAPI 服务（core.py 为纯逻辑，main.py 为路由）
data/           示例 SSTable（3 份 JSONL）
tests/          pytest 自测（临时目录隔离）
scripts/        可试跑的 curl 请求集合
Dockerfile, docker-compose.yml, requirements.txt
```
