#!/usr/bin/env bash
# 可试跑的 API 请求集合。默认对接 docker compose 暴露的 http://127.0.0.1:8000
# 用法：BASE_URL=http://127.0.0.1:8000 ./scripts/demo_requests.sh
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8000}"
j() { python3 -m json.tool --no-ensure-ascii 2>/dev/null || cat; }

echo "== 0. 健康/文件清单 =="
curl -fsS "$BASE_URL/files" | j

echo "== 1. 单键最新读取（省略 snapshot -> 全局最高序号） =="
curl -fsS "$BASE_URL/keys/alpha" | j

echo "== 2. 单键快照读取（不晚于快照的最高序号） =="
curl -fsS "$BASE_URL/keys/alpha?snapshot=2" | j

echo "== 3. 限定单文件 + 快照读取 =="
curl -fsS "$BASE_URL/keys/beta?file=sstable-1.jsonl&snapshot=1" | j

echo "== 4. tombstone / 不存在 -> 404 =="
curl -s -o /dev/null -w "gamma 最新读取 HTTP %{http_code}\n" "$BASE_URL/keys/gamma"
curl -s -o /dev/null -w "未知 key HTTP %{http_code}\n" "$BASE_URL/keys/ghost"

echo "== 5. 压实：三文件全选，快照 [1,2]，上限 1000 字节 =="
curl -fsS -X POST "$BASE_URL/compact" \
  -H 'Content-Type: application/json' \
  -d '{"files":["sstable-1.jsonl","sstable-2.jsonl","sstable-3.jsonl"],
       "snapshots":[1,2],"max_bytes":1000}' | j

echo "== 6. 同值去重场景：快照 [2,4]（alpha seq2 被同值 seq3 取代） =="
curl -fsS -X POST "$BASE_URL/compact" \
  -H 'Content-Type: application/json' \
  -d '{"files":["sstable-1.jsonl","sstable-2.jsonl","sstable-3.jsonl"],
       "snapshots":[2,4],"max_bytes":10000}' | j

echo "== 7. 超上限：只返回最少所需字节（HTTP 413） =="
curl -s -w "\nHTTP %{http_code}\n" -X POST "$BASE_URL/compact" \
  -H 'Content-Type: application/json' \
  -d '{"files":["sstable-1.jsonl","sstable-2.jsonl","sstable-3.jsonl"],
       "snapshots":[1,2],"max_bytes":10}'
