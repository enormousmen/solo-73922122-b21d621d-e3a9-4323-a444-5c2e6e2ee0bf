#!/usr/bin/env bash
# 换表演示：在临时目录里启动一份可写的独立服务实例，签发凭证 -> 修改表
# -> 服务端 409 拒发 -> 旧凭证仍可离线核验。
#
# 用法：./scripts/demo_table_swap.sh [PORT]
# 依赖：python3 + uvicorn（或先 docker compose up 后仅用 demo_requests.sh）
set -euo pipefail

PORT="${1:-8021}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'kill "${PID:-}" 2>/dev/null || true; rm -rf "$TMP"' EXIT

mkdir -p "$TMP/data"
cat > "$TMP/data/f1.jsonl" <<'EOF'
{"key": "alpha", "seq": 1, "value": "a-v1"}
{"key": "alpha", "seq": 2, "value": "a-v2"}
EOF
cat > "$TMP/data/f2.jsonl" <<'EOF'
{"key": "alpha", "seq": 3, "value": "a-v3"}
EOF

SSTABLE_DATA_DIR="$TMP/data" PYTHONPATH="$ROOT" \
  python3 -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT" \
  > "$TMP/uvicorn.log" 2>&1 &
PID=$!
for _ in $(seq 1 50); do
  curl -fsS "http://127.0.0.1:$PORT/files" >/dev/null 2>&1 && break
  sleep 0.1
done

BASE="http://127.0.0.1:$PORT"
BODY='{"files":["f1.jsonl","f2.jsonl"]}'
DIGEST="$(curl -fsS -X POST "$BASE/digests" -H 'Content-Type: application/json' -d "$BODY" \
  | python3 -c 'import json,sys;print(json.load(sys.stdin)["digest"])')"
PUBKEY="$(curl -fsS "$BASE/receipts/key" | python3 -c 'import json,sys;print(json.load(sys.stdin)["public_key"])')"

curl -fsS --get "$BASE/evidence/alpha" \
  --data-urlencode "digest=$DIGEST" --data-urlencode "snapshot=1" > "$TMP/evidence.json"

echo "== 换表前：alpha@1 取证成功 =="
python3 - "$TMP/evidence.json" <<'PY'
import json, sys
ev = json.load(open(sys.argv[1]))
print("seq =", ev["seq"], "value =", ev["value"], "interval =", ev["interval"])
PY

echo "== 修改挂载表内容（同文件名） =="
cat > "$TMP/data/f1.jsonl" <<'EOF'
{"key": "alpha", "seq": 1, "value": "a-v1-CHANGED"}
{"key": "alpha", "seq": 2, "value": "a-v2"}
EOF

CODE="$(curl -s -o "$TMP/swap.json" -w '%{http_code}' --get "$BASE/evidence/alpha" \
  --data-urlencode "digest=$DIGEST" --data-urlencode "snapshot=1")"
echo "== 换表后：同一摘要再次取证 HTTP $CODE（预期 409） =="
python3 -m json.tool --no-ensure-ascii "$TMP/swap.json" 2>/dev/null || cat "$TMP/swap.json"
test "$CODE" = "409"

echo "== 旧凭证 + 旧摘要 + 公钥离线核验（预期 valid=true） =="
python3 - "$TMP/evidence.json" "$DIGEST" "$PUBKEY" "$BASE" <<'PY'
import json, sys, urllib.request
ev_path, digest, pubkey, base = sys.argv[1:5]
ev = json.load(open(ev_path))
body = json.dumps({
    "receipt": ev["receipt"], "key": "alpha", "value": ev["value"],
    "snapshot": 1, "digest": digest, "public_key": pubkey,
}).encode()
req = urllib.request.Request(
    base + "/receipts/verify", data=body,
    headers={"Content-Type": "application/json"}, method="POST",
)
out = json.load(urllib.request.urlopen(req))
print(json.dumps({"valid": out["valid"], "interval": out["interval"]}, ensure_ascii=False))
assert out["valid"] is True
PY

echo "换表演示通过。"
