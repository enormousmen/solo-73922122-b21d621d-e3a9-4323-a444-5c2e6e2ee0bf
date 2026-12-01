#!/usr/bin/env bash
# 可试跑的 API 请求集合。默认对接 docker compose 暴露的 http://127.0.0.1:8000
# 用法：BASE_URL=http://127.0.0.1:8000 ./scripts/demo_requests.sh
#
# 本脚本演示两块能力：
#   A. 压实（原功能）
#   B. 摘要 / 取证 / 离线核验（本次新增）
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8000}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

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

echo
echo "======== B. 摘要 / 取证 / 离线核验 ========"

echo "== 8. 取证公钥（接收方留存一次） =="
curl -fsS "$BASE_URL/receipts/key" | tee "$WORK/key.json" | j

echo "== 9. 为所选挂载表生成摘要（接收方事先留存） =="
curl -fsS -X POST "$BASE_URL/digests" \
  -H 'Content-Type: application/json' \
  -d '{"files":["sstable-1.jsonl","sstable-2.jsonl","sstable-3.jsonl"]}' \
  | tee "$WORK/digest.json" | j
DIGEST="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["digest"])' "$WORK/digest.json")"
PUBKEY="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["public_key"])' "$WORK/key.json")"

echo "== 10. alpha 快照 2 取证：命中 seq=2，区间 [2,3) =="
curl -fsS --get "$BASE_URL/evidence/alpha" \
  --data-urlencode "digest=$DIGEST" --data-urlencode "snapshot=2" \
  | tee "$WORK/evidence.json" | j

echo "== 11. beta 快照 2：命中删除 -> 404（无可见值不签发） =="
curl -s -o /dev/null -w "beta@2 HTTP %{http_code}\n" \
  --get "$BASE_URL/evidence/beta" \
  --data-urlencode "digest=$DIGEST" --data-urlencode "snapshot=2"

echo "== 12. 接收方核验：快照在区间内 -> valid=true =="
curl -fsS -X POST "$BASE_URL/receipts/verify" \
  -H 'Content-Type: application/json' \
  -d "$(python3 - "$WORK" <<'PY'
import json, sys
w = sys.argv[1]
ev = json.load(open(f"{w}/evidence.json"))
d = json.load(open(f"{w}/digest.json"))
k = json.load(open(f"{w}/key.json"))
print(json.dumps({
    "receipt": ev["receipt"], "key": "alpha", "value": ev["value"],
    "snapshot": 2, "digest": d["digest"], "public_key": k["public_key"],
}, ensure_ascii=False))
PY
)" | j

echo "== 13. 接收方核验：快照 3 已进入下一版本 -> 区间不含（valid=false） =="
curl -fsS -X POST "$BASE_URL/receipts/verify" \
  -H 'Content-Type: application/json' \
  -d "$(python3 - "$WORK" <<'PY'
import json, sys
w = sys.argv[1]
ev = json.load(open(f"{w}/evidence.json"))
print(json.dumps({
    "receipt": ev["receipt"], "key": "alpha", "value": ev["value"],
    "snapshot": 3,
}))
PY
)" | j

echo "== 14. 篡改值 -> valid=false, checks.value=false =="
curl -fsS -X POST "$BASE_URL/receipts/verify" \
  -H 'Content-Type: application/json' \
  -d "$(python3 - "$WORK" <<'PY'
import json, sys
w = sys.argv[1]
ev = json.load(open(f"{w}/evidence.json"))
print(json.dumps({
    "receipt": ev["receipt"], "key": "alpha", "value": "forged",
    "snapshot": 2,
}))
PY
)" | j

echo "== 15. 摘要不符（换表）场景 =="
echo "   (15a) 用“另一张表”的摘要核验旧凭证 -> digest 检查失败（valid=false），"
echo "         但签名/证明/区间检查仍为 true，说明凭证本身真实、只是不属于该表。"
OTHER="$(curl -fsS -X POST "$BASE_URL/digests" \
  -H 'Content-Type: application/json' \
  -d '{"files":["sstable-1.jsonl"]}' | python3 -c 'import json,sys;print(json.load(sys.stdin)["digest"])')"
curl -fsS -X POST "$BASE_URL/receipts/verify" \
  -H 'Content-Type: application/json' \
  -d "$(python3 - "$WORK" "$OTHER" <<'PY'
import json, sys
w, other = sys.argv[1], sys.argv[2]
ev = json.load(open(f"{w}/evidence.json"))
print(json.dumps({
    "receipt": ev["receipt"], "key": "alpha", "value": ev["value"],
    "snapshot": 2, "digest": other,
}, ensure_ascii=False))
PY
)" | python3 -c 'import json,sys; v=json.load(sys.stdin); print("valid =", v["valid"], "| digest check =", v["checks"]["digest"], "| signature =", v["checks"]["signature"])'

echo "   (15b) 旧凭证 + 旧摘要 + 公钥仍可离线核验，不访问服务端表："
curl -fsS -X POST "$BASE_URL/receipts/verify" \
  -H 'Content-Type: application/json' \
  -d "$(python3 - "$WORK" <<'PY'
import json, sys
w = sys.argv[1]
ev = json.load(open(f"{w}/evidence.json"))
d = json.load(open(f"{w}/digest.json"))
k = json.load(open(f"{w}/key.json"))
print(json.dumps({
    "receipt": ev["receipt"], "key": "alpha", "value": ev["value"],
    "snapshot": 2, "digest": d["digest"], "public_key": k["public_key"],
}))
PY
)" | python3 -c 'import json,sys; v=json.load(sys.stdin); print("valid =", v["valid"])'
echo "   真正的“挂载表被替换后拒发”需可写数据目录，见 scripts/demo_table_swap.sh。"

echo
echo "打开 $BASE_URL/docs 可交互演示以上全部接口。"
